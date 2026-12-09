package com.nfcdumper;

import android.content.Context;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pilots the native exploit_writer binary to dump the S3NRN82 bootloader ROM.
 *
 * The timing-critical I2C probing (25ms intervals) and transition decoding
 * run inside the native ARM64 binary; this class deploys it, runs it via su,
 * and parses its stdout progress lines.
 *
 * Output format from the binary:
 *   [n/1024] 0xAAAA: XXXXXXXX XXXXXXXX  (pct% | Xs/read | ETA Xm)
 *
 * The binary writes incrementally to /data/local/tmp/rom_dump.bin and
 * supports resume (checks existing file size on start).
 */
public final class RomDumper {

    private static final String TAG = "RomDumper";
    private static final String BINARY_ASSET = "exploit_writer_arm64";
    private static final String BINARY_PATH = "/data/local/tmp/exploit_writer";
    private static final String DUMP_PATH = "/data/local/tmp/rom_dump.bin";
    private static final int ROM_SIZE = 8192;
    private static final int WORDS_PER_READ = 2;
    private static final int BYTES_PER_READ = WORDS_PER_READ * 4;
    private static final int TOTAL_READS = ROM_SIZE / BYTES_PER_READ;

    // [5/1024] 0x0028: 000002FF 000001D5  (0.5% | 29s/read | ETA 496m)
    private static final Pattern PROGRESS_RE = Pattern.compile(
            "^\\[(\\d+)/(\\d+)] 0x([0-9A-Fa-f]+): ([0-9A-Fa-f]+) ([0-9A-Fa-f]+)\\s+\\(([^)]+)\\)");

    // FAIL [3/3] 0x1234
    private static final Pattern FAIL_RE = Pattern.compile(
            "^FAIL \\[\\d+/\\d+] 0x([0-9A-Fa-f]+)");

    private volatile Process suProcess;
    private volatile Thread workerThread;
    private volatile boolean running;
    private final Context appContext;
    private final Callback callback;

    public interface Callback {
        /** Called on each successful read. */
        void onProgress(int readsDone, int totalReads, int address,
                        long word0, long word1, String stats);

        /** Called when a single address fails all retries. */
        void onReadFailed(int address);

        /** Called when the dump is fully complete. */
        void onComplete(String dumpFilePath);

        /** Called on fatal error (binary missing, permission denied, etc). */
        void onError(String message);

        /** Called with log lines not matching progress (debug info). */
        void onLog(String line);
    }

    public RomDumper(Context context, Callback callback) {
        this.appContext = context.getApplicationContext();
        this.callback = callback;
    }

    /** Deploy the native binary and start the ROM dump. */
    public void start() {
        if (running) return;
        running = true;
        workerThread = new Thread(this::run, "RomDumper-Worker");
        workerThread.start();
    }

    /** Cancel a running dump. The binary writes incrementally so progress is kept. */
    public void stop() {
        running = false;
        Process p = suProcess;
        if (p != null) {
            p.destroy();
        }
        Thread t = workerThread;
        if (t != null) {
            t.interrupt();
            try { t.join(5000); } catch (InterruptedException ignored) {}
        }
    }

    public boolean isRunning() {
        return running;
    }

    /** Delete the partial dump file so the next run starts from scratch. */
    public void resetDump() {
        execRoot("rm -f " + DUMP_PATH);
    }

    /** Returns the number of bytes already dumped (for resume display). */
    public int getDumpedBytes() {
        try {
            String out = execRoot("stat -c %s " + DUMP_PATH + " 2>/dev/null || echo 0");
            return Integer.parseInt(out.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** Pull the dump file to app-internal storage. Returns the local File or null. */
    public File pullDump() {
        File local = new File(appContext.getFilesDir(), "rom_dump.bin");
        String cmd = "cp " + DUMP_PATH + " " + local.getAbsolutePath()
                + " && chmod 644 " + local.getAbsolutePath();
        execRoot(cmd);
        if (local.exists() && local.length() > 0) {
            return local;
        }
        return null;
    }

    /** Run a single 2-word read at the given address (for verification). */
    public void startMultiRead(int address) {
        if (running) return;
        running = true;
        workerThread = new Thread(() -> runCommand("multiread", address), "RomDumper-MultiRead");
        workerThread.start();
    }

    private void run() {
        runCommand("romdump", -1);
    }

    private void runCommand(String command, int patchAddress) {
        try {
            if (!deployBinary()) {
                callback.onError("Cannot deploy native binary to device");
                running = false;
                return;
            }

            callback.onLog("Starting " + command + "...");

            String cmd = BINARY_PATH + " " + command;
            suProcess = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});

            BufferedReader stdout = new BufferedReader(
                    new InputStreamReader(suProcess.getInputStream()));
            BufferedReader stderr = new BufferedReader(
                    new InputStreamReader(suProcess.getErrorStream()));

            // Read stderr in a separate thread
            Thread stderrThread = new Thread(() -> {
                try {
                    String line;
                    while ((line = stderr.readLine()) != null) {
                        Log.w(TAG, "stderr: " + line);
                    }
                } catch (IOException ignored) {}
            }, "RomDumper-Stderr");
            stderrThread.setDaemon(true);
            stderrThread.start();

            String line;
            while (running && (line = stdout.readLine()) != null) {
                parseLine(line);
            }

            int exitCode = suProcess.waitFor();
            Log.i(TAG, command + " exited with code " + exitCode);

            if (running && "romdump".equals(command)) {
                int dumpedBytes = getDumpedBytes();
                if (dumpedBytes >= ROM_SIZE) {
                    callback.onComplete(DUMP_PATH);
                } else {
                    callback.onError("Dump incomplete: " + dumpedBytes + "/" + ROM_SIZE
                            + " bytes (exit code " + exitCode + ")");
                }
            }
        } catch (IOException e) {
            Log.e(TAG, "IO error", e);
            callback.onError("IO error: " + e.getMessage());
        } catch (InterruptedException e) {
            Log.i(TAG, "Interrupted");
        } finally {
            running = false;
        }
    }

    private void parseLine(String line) {
        Matcher m = PROGRESS_RE.matcher(line);
        if (m.find()) {
            int readNum = Integer.parseInt(m.group(1));
            int total = Integer.parseInt(m.group(2));
            int addr = Integer.parseInt(m.group(3), 16);
            long w0 = Long.parseLong(m.group(4), 16);
            long w1 = Long.parseLong(m.group(5), 16);
            String stats = m.group(6);
            callback.onProgress(readNum, total, addr, w0, w1, stats);
            return;
        }

        Matcher fm = FAIL_RE.matcher(line);
        if (fm.find()) {
            int addr = Integer.parseInt(fm.group(1), 16);
            callback.onReadFailed(addr);
            return;
        }

        callback.onLog(line);
    }

    private boolean deployBinary() {
        try {
            InputStream in = appContext.getAssets().open(BINARY_ASSET);
            File tmp = new File(appContext.getCacheDir(), BINARY_ASSET);
            FileOutputStream out = new FileOutputStream(tmp);
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            out.close();
            in.close();

            // Push to /data/local/tmp and make executable
            String localPath = tmp.getAbsolutePath();
            String cmd = "cp " + localPath + " " + BINARY_PATH
                    + " && chmod 755 " + BINARY_PATH;
            String result = execRoot(cmd);
            Log.i(TAG, "Deploy: " + result);

            // Verify it exists
            String check = execRoot("test -x " + BINARY_PATH + " && echo OK || echo FAIL");
            return check.trim().startsWith("OK");
        } catch (IOException e) {
            Log.e(TAG, "Deploy failed", e);
            return false;
        }
    }

    private static String execRoot(String command) {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", command});
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line).append('\n');
            p.waitFor();
            return sb.toString();
        } catch (Exception e) {
            Log.e(TAG, "execRoot failed: " + command, e);
            return "";
        }
    }

    /** Verify a pulled dump against a reference ROM loaded from assets. */
    public static VerifyResult verifyDump(Context context, File dumpFile, String referenceAsset) {
        try {
            byte[] dump = readFile(dumpFile);
            InputStream refIn = context.getAssets().open(referenceAsset);
            byte[] ref = readStream(refIn);
            refIn.close();

            if (dump.length != ref.length) {
                return new VerifyResult(false, 0, dump.length, ref.length,
                        "Size mismatch: " + dump.length + " vs " + ref.length);
            }

            int mismatches = 0;
            int firstMismatchOffset = -1;
            for (int i = 0; i < dump.length; i++) {
                if (dump[i] != ref[i]) {
                    mismatches++;
                    if (firstMismatchOffset < 0) firstMismatchOffset = i;
                }
            }

            if (mismatches == 0) {
                return new VerifyResult(true, 0, dump.length, ref.length,
                        "Perfect match: " + dump.length + " bytes identical");
            }
            return new VerifyResult(false, mismatches, dump.length, ref.length,
                    mismatches + " byte(s) differ, first at offset 0x"
                            + Integer.toHexString(firstMismatchOffset));
        } catch (IOException e) {
            return new VerifyResult(false, -1, 0, 0, "Error: " + e.getMessage());
        }
    }

    public static class VerifyResult {
        public final boolean match;
        public final int mismatchCount;
        public final int dumpSize;
        public final int refSize;
        public final String message;

        VerifyResult(boolean match, int mismatchCount, int dumpSize, int refSize, String message) {
            this.match = match;
            this.mismatchCount = mismatchCount;
            this.dumpSize = dumpSize;
            this.refSize = refSize;
            this.message = message;
        }
    }

    private static byte[] readFile(File f) throws IOException {
        FileInputStream fis = new FileInputStream(f);
        byte[] data = readStream(fis);
        fis.close();
        return data;
    }

    private static byte[] readStream(InputStream in) throws IOException {
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf, total, buf.length - total)) > 0) {
            total += n;
            if (total == buf.length) {
                byte[] bigger = new byte[buf.length * 2];
                System.arraycopy(buf, 0, bigger, 0, total);
                buf = bigger;
            }
        }
        byte[] result = new byte[total];
        System.arraycopy(buf, 0, result, 0, total);
        return result;
    }
}
