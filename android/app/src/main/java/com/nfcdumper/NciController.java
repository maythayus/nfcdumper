package com.nfcdumper;

import android.util.Log;
import java.io.InputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;

/**
 * Direct NCI controller for Samsung S3NRN82 via /dev/sec-nfc.
 *
 * Launches /data/local/tmp/nfc_relay (hand-assembled ARM32 ELF) inside su.
 * The binary performs open(), ioctl(SEC_NFC_SET_MODE=0x40045301, 1),
 * dup2 to fd 3, then execs sh with a dd-based bidirectional relay.
 *
 * STATUS: ioctl path verified. open() succeeds, SET_MODE returns OK
 * (kernel: "sec_nfc_set_mode: NFC mode is : 1"). However NCI commands
 * fail because the chip needs its firmware loaded first:
 *   kernel: "sec_nfc_read: read failed: return: -6 count: 258"  (-ENXIO)
 *   kernel: "nfc_state_print: en:1 firm:0 power:1 irq:0"
 *
 * The Samsung HAL (sec.android.hardware.nfc@1.2-service) normally loads
 * /vendor/firmware/nfc/sec_s3nrn82_firmware.bin (148KB) through the same
 * device after setting mode=1. Without firmware the chip's bootloader
 * cannot process NCI frames and read() fails with -ENXIO.
 *
 * Next step: either reverse-engineer the Samsung firmware download
 * protocol from nfc_nci_sec.so, or use the HAL's HIDL INfc interface
 * (android.hardware.nfc@1.2::INfc) and let it handle firmware/transport.
 */
public final class NciController {

    private static final String TAG = "NciController";
    private static final String NFC_DEV = "/dev/sec-nfc";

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

    public interface Callback {
        void onStateChange(String state);
        void onError(String error);
        void onDataExchange(String direction, byte[] data, int len);
    }

    public NciController(MifareEmulator emulator, Callback callback) {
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
        execRoot("svc nfc enable");
        notify("Stopped");
    }

    private void run() {
        try {
            notify("Stopping NFC service...");
            execRoot("svc nfc disable");
            Thread.sleep(1000);

            notify("Launching native NFC relay (root)...");
            suProcess = Runtime.getRuntime().exec(new String[]{"su", "-c",
                "/data/local/tmp/nfc_relay"});
            Thread.sleep(500);

            try {
                int exit = suProcess.exitValue();
                String stderr = readStream(suProcess.getErrorStream());
                error("nfc_relay exited immediately (rc=" + exit + "): " + stderr);
                return;
            } catch (IllegalThreadStateException ok) {
                // still running — good
            }

            nfcIn = suProcess.getInputStream();
            nfcOut = suProcess.getOutputStream();
            notify("NFC relay running — device opened with ioctl SET_MODE");

            notify("NCI reset...");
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
        byte[] hdr = new byte[3];
        if (timeoutMs > 0) {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (nfcIn.available() < 3) {
                if (System.currentTimeMillis() > deadline) return null;
                Thread.sleep(10);
            }
        } else {
            while (nfcIn.available() < 3 && running) Thread.sleep(10);
            if (!running) return null;
        }
        int n = nfcIn.read(hdr, 0, 3);
        if (n < 3) return null;

        int payloadLen = hdr[2] & 0xFF;
        byte[] msg = new byte[3 + payloadLen];
        System.arraycopy(hdr, 0, msg, 0, 3);
        if (payloadLen > 0) {
            int read = 0;
            while (read < payloadLen) {
                int r = nfcIn.read(msg, 3 + read, payloadLen - read);
                if (r < 0) return null;
                read += r;
            }
        }
        Log.d(TAG, "RX: " + bytesToHex(msg));
        return msg;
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
