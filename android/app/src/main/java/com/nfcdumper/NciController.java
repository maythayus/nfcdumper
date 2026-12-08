package com.nfcdumper;

import android.content.Context;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;

/**
 * Direct NCI controller for Samsung S3NRN82.
 *
 * Talks to the chip via the Samsung HAL's HIDL interface
 * (android.hardware.nfc@1.2::INfc), through a root helper process:
 *
 *   su -c "CLASSPATH=/data/local/tmp/hidl_nci.dex app_process / HidlNciRelay"
 *
 * The HAL handles firmware download and the /dev/sec-nfc ioctl dance for us;
 * we only exchange NCI frames. Framing on the relay's stdout:
 *   'D' <nci_frame>        data packet (payload length in byte 2)
 *   'E' <event> <status>   HAL event (e.g. OPEN_CPLT = 00 00)
 *   'L' <ascii> '\n'       diagnostic log line
 * stdin is raw NCI bytes.
 *
 * Preconditions: svc nfc disable before start, svc nfc enable on stop.
 */
public final class NciController {

    private static final String TAG = "NciController";
    private static final String DEX_ASSET = "hidl_nci.dex";
    private static final String DEX_PATH = "/data/local/tmp/hidl_nci.dex";
    private static final String RELAY_CLASS = "HidlNciRelay";
    private static final int RELAY_OPEN_TIMEOUT_MS = 8000;

    private static final int MT_DATA = 0x00;
    private static final int MT_CMD  = 0x20;
    private static final int MT_RSP  = 0x40;
    private static final int MT_NTF  = 0x60;
    private static final int MT_MASK = 0xE0;

    private static final int GID_CORE = 0x00;
    private static final int GID_RF   = 0x01;
    private static final int GID_MASK = 0x0F;

    private static final int OID_CORE_RESET      = 0x00;
    private static final int OID_CORE_INIT        = 0x01;
    private static final int OID_CORE_SET_CONFIG  = 0x02;
    private static final int OID_RF_DISCOVER_MAP  = 0x00;
    private static final int OID_RF_DISCOVER      = 0x03;
    private static final int OID_RF_DEACTIVATE    = 0x06;
    private static final int OID_RF_DATA          = 0x06;
    private static final int OID_RF_INTF_ACTIVATED = 0x05;

    private static final int PARAM_LA_BIT_FRAME_SDD = 0x30;
    private static final int PARAM_LA_PLATFORM_CFG  = 0x31;
    private static final int PARAM_LA_SEL_INFO      = 0x32;
    private static final int PARAM_LA_NFCID1        = 0x33;

    private static final int NCI_STATUS_OK = 0x00;

    private Process suProcess;
    private InputStream nfcIn;
    private OutputStream nfcOut;
    private MifareEmulator emulator;
    private Thread workerThread;
    private volatile boolean running;
    private Callback callback;
    private Context appContext;
    private boolean openCpltSeen;

    public interface Callback {
        void onStateChange(String state);
        void onError(String error);
        void onDataExchange(String direction, byte[] data, int len);
    }

    public NciController(Context context, MifareEmulator emulator, Callback callback) {
        this.appContext = context.getApplicationContext();
        this.emulator = emulator;
        this.callback = callback;
    }

    public void start() {
        running = true;
        workerThread = new Thread(this::run, "NCI-Worker");
        workerThread.start();
    }

    public void stop() {
        running = false;
        if (workerThread != null) {
            workerThread.interrupt();
            try { workerThread.join(3000); } catch (InterruptedException ignored) {}
        }
        closeDevice();
        // Make sure no relay is still holding the HAL from this (or a crashed earlier) run.
        execRoot("pkill -f " + RELAY_CLASS + " 2>/dev/null; sleep 1; svc nfc enable");
        notify("Stopped");
    }

    private void run() {
        try {
            notify("Deploying HIDL relay...");
            if (!deployRelayDex()) { error("Could not deploy HIDL relay dex"); return; }

            // Defensive: kill any stale relay that may still own the HAL.
            execRoot("pkill -f " + RELAY_CLASS + " 2>/dev/null; sleep 1");

            notify("Disabling Android NFC service (releases HAL)...");
            execRoot("svc nfc disable");
            Thread.sleep(1500);

            notify("Launching HIDL NCI relay (root)...");
            suProcess = Runtime.getRuntime().exec(new String[]{"su", "-c",
                "CLASSPATH=" + DEX_PATH + " exec app_process / " + RELAY_CLASS});
            nfcIn = suProcess.getInputStream();
            nfcOut = suProcess.getOutputStream();

            notify("Waiting for HAL OPEN_CPLT...");
            if (!waitOpenCplt()) {
                error("HAL did not fire OPEN_CPLT within " + RELAY_OPEN_TIMEOUT_MS + " ms");
                return;
            }
            notify("HAL ready — sending NCI init sequence");

            if (!nciReset()) { error("CORE_RESET failed"); return; }
            if (!nciInit())  { error("CORE_INIT failed"); return; }

            notify("Configuring Listen-A...");
            if (!nciSetListenParams()) { error("SET_CONFIG failed"); return; }

            notify("Mapping NFC-A Listen to Frame interface...");
            if (!nciDiscoverMap()) { error("DISCOVER_MAP failed"); return; }

            notify("Starting discovery...");
            if (!nciDiscover()) { error("DISCOVER failed"); return; }

            notify("Listening — waiting for reader...");
            dataLoop();

        } catch (InterruptedException e) {
            Log.d(TAG, "Worker interrupted");
        } catch (IOException e) {
            error("I/O error: " + e.getMessage());
        } finally {
            closeDevice();
        }
    }

    private boolean nciReset() throws IOException, InterruptedException {
        nciSend(new byte[]{(byte)(MT_CMD | GID_CORE), OID_CORE_RESET, 0x01, 0x01});
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && (rsp[0] & MT_MASK) == MT_RSP && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciInit() throws IOException, InterruptedException {
        nciSend(new byte[]{(byte)(MT_CMD | GID_CORE), OID_CORE_INIT, 0x00});
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && (rsp[0] & MT_MASK) == MT_RSP && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciSetListenParams() throws IOException, InterruptedException {
        byte[] uid = {(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};

        byte[] cfg = new byte[]{
            (byte)(MT_CMD | GID_CORE), OID_CORE_SET_CONFIG, 0x00,
            0x04,
            (byte) PARAM_LA_BIT_FRAME_SDD, 0x01, 0x04,
            (byte) PARAM_LA_PLATFORM_CFG,  0x01, 0x00,
            (byte) PARAM_LA_SEL_INFO,      0x01, 0x08,
            (byte) PARAM_LA_NFCID1,        0x04, uid[0], uid[1], uid[2], uid[3],
        };
        cfg[2] = (byte)(cfg.length - 3);
        nciSend(cfg);
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciDiscoverMap() throws IOException, InterruptedException {
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), OID_RF_DISCOVER_MAP, 0x04,
            0x01,
            0x01, 0x02, 0x01
        });
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciDiscover() throws IOException, InterruptedException {
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), OID_RF_DISCOVER, 0x03,
            0x01,
            (byte) 0x80, 0x01
        });
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private void dataLoop() throws IOException, InterruptedException {
        while (running) {
            byte[] msg = nciRecv(0);
            if (msg == null) continue;

            int mt  = msg[0] & MT_MASK;
            int gid = msg[0] & GID_MASK;
            int oid = msg[1] & 0x3F;

            if (mt == MT_NTF && gid == GID_RF && oid == OID_RF_INTF_ACTIVATED) {
                notify("Reader activated — emulating card");
                emulator.reset();
                continue;
            }

            if (mt == MT_NTF && gid == GID_RF && oid == OID_RF_DATA) {
                if (msg.length < 5) continue;
                int dataLen = msg.length - 4;
                byte[] cmdData = Arrays.copyOfRange(msg, 4, msg.length);
                if (callback != null) callback.onDataExchange("RX", cmdData, dataLen);

                MifareEmulator.Response resp = emulator.process(cmdData, dataLen);
                if (resp.length != 0) {
                    int absLen = Math.abs(resp.length);
                    sendDataPacket(resp.data, absLen);
                    if (callback != null) callback.onDataExchange("TX", resp.data, absLen);
                }
                continue;
            }

            if (mt == MT_NTF && gid == GID_RF && oid == OID_RF_DEACTIVATE) {
                notify("Reader deactivated");
                continue;
            }
        }
    }

    private void sendDataPacket(byte[] data, int len) throws IOException {
        byte[] pkt = new byte[4 + len];
        pkt[0] = (byte)(MT_DATA);
        pkt[1] = 0x00;
        pkt[2] = (byte)(len + 1);
        pkt[3] = 0x00;
        System.arraycopy(data, 0, pkt, 4, len);
        nciSend(pkt);
    }

    private void nciSend(byte[] packet) throws IOException {
        Log.d(TAG, "TX: " + bytesToHex(packet));
        nfcOut.write(packet);
        nfcOut.flush();
    }

    private byte[] nciRecv(int timeoutMs) throws IOException, InterruptedException {
        long deadline = timeoutMs > 0 ? System.currentTimeMillis() + timeoutMs : Long.MAX_VALUE;
        while (running) {
            int marker = readByteWithTimeout(deadline);
            if (marker < 0) return null;
            if (marker == 'D') {
                return readNciFrame();
            } else if (marker == 'E') {
                int ev = readByteBlocking();
                int st = readByteBlocking();
                if (ev < 0 || st < 0) return null;
                Log.d(TAG, "HAL event " + ev + " status " + st);
                if (ev == 0) openCpltSeen = true;   // NFC_EVENT_OPEN_CPLT
            } else if (marker == 'L') {
                StringBuilder sb = new StringBuilder();
                while (true) {
                    int c = readByteBlocking();
                    if (c < 0 || c == '\n') break;
                    sb.append((char) c);
                }
                Log.d(TAG, "[relay] " + sb);
            } else {
                Log.w(TAG, "Unknown relay marker: 0x" + Integer.toHexString(marker));
            }
        }
        return null;
    }

    private boolean waitOpenCplt() throws IOException, InterruptedException {
        long deadline = System.currentTimeMillis() + RELAY_OPEN_TIMEOUT_MS;
        while (running && !openCpltSeen) {
            int marker = readByteWithTimeout(deadline);
            if (marker < 0) return false;
            if (marker == 'E') {
                int ev = readByteBlocking();
                int st = readByteBlocking();
                if (ev < 0 || st < 0) return false;
                Log.d(TAG, "HAL event " + ev + " status " + st + " (during open wait)");
                if (ev == 0) openCpltSeen = true;
            } else if (marker == 'L') {
                StringBuilder sb = new StringBuilder();
                while (true) {
                    int c = readByteBlocking();
                    if (c < 0 || c == '\n') break;
                    sb.append((char) c);
                }
                Log.d(TAG, "[relay] " + sb);
            } else if (marker == 'D') {
                // Unexpected data before OPEN_CPLT — drain the frame.
                readNciFrame();
            }
        }
        return openCpltSeen;
    }

    private int readByteWithTimeout(long deadline) throws IOException, InterruptedException {
        while (nfcIn.available() == 0) {
            if (System.currentTimeMillis() > deadline) return -1;
            Thread.sleep(10);
            if (!running) return -1;
        }
        return nfcIn.read();
    }

    private int readByteBlocking() throws IOException, InterruptedException {
        while (nfcIn.available() == 0) {
            Thread.sleep(5);
            if (!running) return -1;
        }
        return nfcIn.read();
    }

    private byte[] readNciFrame() throws IOException, InterruptedException {
        byte[] hdr = new byte[3];
        for (int i = 0; i < 3; i++) {
            int b = readByteBlocking();
            if (b < 0) return null;
            hdr[i] = (byte) b;
        }
        int payloadLen = hdr[2] & 0xFF;
        byte[] msg = new byte[3 + payloadLen];
        System.arraycopy(hdr, 0, msg, 0, 3);
        for (int i = 0; i < payloadLen; i++) {
            int b = readByteBlocking();
            if (b < 0) return null;
            msg[3 + i] = (byte) b;
        }
        Log.d(TAG, "RX: " + bytesToHex(msg));
        return msg;
    }

    private boolean deployRelayDex() {
        try {
            File target = new File(DEX_PATH);
            // Always re-copy to catch upgrades. Writing to /data/local/tmp from the
            // app's UID isn't allowed by SELinux, so write to app-private first and
            // use root to move it to /data/local/tmp.
            File staging = new File(appContext.getCacheDir(), DEX_ASSET);
            try (InputStream is = appContext.getAssets().open(DEX_ASSET);
                 OutputStream os = new FileOutputStream(staging)) {
                byte[] buf = new byte[4096];
                int r;
                while ((r = is.read(buf)) > 0) os.write(buf, 0, r);
            }
            int rc = execRoot("cp " + staging.getAbsolutePath() + " " + DEX_PATH
                + " && chmod 644 " + DEX_PATH + " && chown shell:shell " + DEX_PATH);
            return rc == 0;
        } catch (IOException e) {
            Log.e(TAG, "deployRelayDex", e);
            return false;
        }
    }

    private void closeDevice() {
        try { if (nfcOut != null) nfcOut.close(); } catch (IOException ignored) {}
        try { if (nfcIn != null) nfcIn.close(); } catch (IOException ignored) {}
        if (suProcess != null) {
            suProcess.destroy();
            suProcess = null;
        }
        nfcIn = null;
        nfcOut = null;
    }

    private void notify(String msg) {
        Log.i(TAG, msg);
        if (callback != null) callback.onStateChange(msg);
    }

    private void error(String msg) {
        Log.e(TAG, msg);
        if (callback != null) callback.onError(msg);
    }

private static String readStream(InputStream is) {
        try {
            byte[] buf = new byte[1024];
            int n = is.available() > 0 ? is.read(buf) : 0;
            return n > 0 ? new String(buf, 0, n).trim() : "";
        } catch (Exception e) {
            return "";
        }
    }

    private static int execRoot(String cmd) {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            int rc = p.waitFor();
            if (rc != 0) {
                byte[] err = new byte[512];
                int n = p.getErrorStream().read(err);
                String msg = n > 0 ? new String(err, 0, n).trim() : "(no stderr)";
                Log.w(TAG, "Root cmd rc=" + rc + ": " + cmd + " → " + msg);
            }
            return rc;
        } catch (Exception e) {
            Log.e(TAG, "Root cmd failed: " + cmd, e);
            return -1;
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X ", b & 0xFF));
        return sb.toString().trim();
    }
}
