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
    private static final int RELAY_OPEN_TIMEOUT_MS = 45000;

    private static final int MT_DATA = 0x00;
    private static final int MT_CMD  = 0x20;
    private static final int MT_RSP  = 0x40;
    private static final int MT_NTF  = 0x60;
    private static final int MT_MASK = 0xE0;

    private static final int GID_CORE  = 0x00;
    private static final int GID_RF   = 0x01;
    private static final int GID_NFCEE = 0x02;
    private static final int GID_PROP = 0x0F;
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
            notify("HAL ready (relay did RESET/INIT/coreInitialized)");

            // === MINIMAL SEQUENCE: no CORE_RESET, preserve POST_INIT CLIF ===
            // SAK must be 0x20 — CLIF hardware only responds to REQA with ISO-DEP bit set
            // ISO-DEP APDUs from readers are intercepted in dataLoop
            byte[] uid = emulator.getUid();

            // 1. DISCOVER_MAP
            notify("DISCOVER_MAP...");
            byte[] dm = nciSendRecv(new byte[]{0x21, 0x00, 0x07, 0x02,
                0x04, 0x03, 0x02,
                0x05, 0x03, 0x03
            }, 1000);
            Log.i(TAG, "DISCOVER_MAP RSP: " + (dm != null ? bytesToHex(dm) : "null"));

            // 2. SET_CONFIG: UID + SAK=0x20 (forced) + RF_FIELD_INFO
            notify("Setting UID=" + bytesToHex(uid) + " SAK=0x20...");
            byte[] la = nciSendRecv(new byte[]{0x20, 0x02, 0x16, 0x06,
                0x30, 0x01, 0x04,
                0x31, 0x01, 0x00,
                0x32, 0x01, 0x20,
                0x33, 0x04, uid[0], uid[1], uid[2], uid[3],
                0x38, 0x01, 0x01,
                0x50, 0x01, 0x00
            }, 1000);
            Log.i(TAG, "SET_CONFIG(LA) RSP: " + (la != null ? bytesToHex(la) : "null"));

            // Verify UID
            byte[] gcU = nciSendRecv(new byte[]{0x20, 0x03, 0x02, 0x01, 0x33}, 1000);
            Log.i(TAG, "GET_CONFIG(NFCID1) RSP: " + (gcU != null ? bytesToHex(gcU) : "null"));

            // RF_FIELD_INFO
            nciSendRecv(new byte[]{0x20, 0x02, 0x04, 0x01, (byte)0x80, 0x01, 0x01}, 1000);

            // 3. SET_LISTEN_MODE_ROUTING
            nciSendRecv(new byte[]{0x21, 0x01, 0x0C, 0x00, 0x02,
                0x01, 0x03, 0x00, 0x11, 0x04,
                0x01, 0x03, 0x00, 0x01, 0x05
            }, 1000);

            // 4. RF_DISCOVER (Listen-A)
            notify("Starting discovery...");
            byte[] df = nciSendRecv(new byte[]{0x21, 0x03, 0x03, 0x01,
                (byte)0x80, 0x01
            }, 1000);
            Log.i(TAG, "DISCOVER RSP: " + (df != null ? bytesToHex(df) : "null"));

            notify("Active — UID set, SAK=0x20, APDU interception ON");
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
        // 0x00 = Keep Configuration (preserves HAL's proprietary CLIF setup)
        nciSend(new byte[]{(byte)(MT_CMD | GID_CORE), OID_CORE_RESET, 0x01, 0x00});
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && (rsp[0] & MT_MASK) == MT_RSP && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciInit() throws IOException, InterruptedException {
        nciSend(new byte[]{(byte)(MT_CMD | GID_CORE), OID_CORE_INIT, 0x00});
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && (rsp[0] & MT_MASK) == MT_RSP && rsp[3] == NCI_STATUS_OK;
    }

    private void nciSetDiscoveryParams() throws IOException, InterruptedException {
        byte[] cfg = new byte[]{
            (byte)(MT_CMD | GID_CORE), OID_CORE_SET_CONFIG, 0x00,
            0x04,
            // TOTAL_DURATION (0x00) = discovery loop in ms (1800ms = 0x0708 LE)
            0x00, 0x02, 0x08, 0x07,
            // CON_DEVICES_LIMIT (0x01) = 1
            0x01, 0x01, 0x01,
            // RF_FIELD_INFO (0x80) = enable field detection NTF
            (byte) 0x80, 0x01, 0x01,
            // PA_BAIL_OUT (0x08) = 0 (don't bail out)
            0x08, 0x01, 0x00
        };
        cfg[2] = (byte)(cfg.length - 3);
        nciSend(cfg);
        byte[] rsp = nciRecvRsp(500);
        if (rsp != null) {
            Log.i(TAG, "SET_CONFIG discovery: " + bytesToHex(rsp));
        }
    }

    private boolean nciSetListenParams() throws IOException, InterruptedException {
        byte[] uid = emulator.getUid();
        byte sak = emulator.getSak();

        byte[] cfg = new byte[]{
            (byte)(MT_CMD | GID_CORE), OID_CORE_SET_CONFIG, 0x00,
            0x04,
            (byte) PARAM_LA_BIT_FRAME_SDD, 0x01, 0x04,
            (byte) PARAM_LA_PLATFORM_CFG,  0x01, 0x00,
            (byte) PARAM_LA_SEL_INFO,      0x01, sak,
            (byte) PARAM_LA_NFCID1,        0x04, uid[0], uid[1], uid[2], uid[3],
        };
        cfg[2] = (byte)(cfg.length - 3);
        nciSend(cfg);
        byte[] rsp = nciRecvRsp(500);
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private void nciGetConfig() throws IOException, InterruptedException {
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_CORE), 0x03, 0x04,
            0x04, 0x30, 0x31, 0x32, 0x33
        });
        byte[] rsp = nciRecv(500);
        if (rsp != null) {
            Log.i(TAG, "GET_CONFIG LA params: " + bytesToHex(rsp));
        }
    }

    private void nciReadAllConfig(String label) throws IOException, InterruptedException {
        // Read LA params (0x30-0x33): BIT_FRAME_SDD, PLATFORM_CFG, SEL_INFO, NFCID1
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_CORE), 0x03, 0x05,
            0x04, 0x30, 0x31, 0x32, 0x33
        });
        byte[] r1 = nciRecvRsp(1000);
        Log.i(TAG, label + " LA(30-33): " + (r1 != null ? bytesToHex(r1) : "null"));

        // Read discovery params (0x00, 0x01, 0x80, 0x08)
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_CORE), 0x03, 0x05,
            0x04, 0x00, 0x01, (byte)0x80, 0x08
        });
        byte[] r2 = nciRecvRsp(1000);
        Log.i(TAG, label + " DISC(00,01,80,08): " + (r2 != null ? bytesToHex(r2) : "null"));

        // Read LB params (0x39, 0x3A, 0x3B)
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_CORE), 0x03, 0x04,
            0x03, 0x39, 0x3A, 0x3B
        });
        byte[] r3 = nciRecvRsp(1000);
        Log.i(TAG, label + " LB(39-3B): " + (r3 != null ? bytesToHex(r3) : "null"));
    }

    private void nciSamsungSimSlot() throws IOException, InterruptedException {
        // Samsung proprietary NCI command: Select SIM Slot = 1
        // This is the 10-byte command sent right after POST_INIT by the standard stack.
        // Likely a SET_CONFIG with Samsung-specific param for SIM slot selection.
        // From log: "nfa_dm_set_init_nci_params(): Select SIM Slot =1, Send data (0x1)"
        // Try as vendor-specific CMD (GID=0x0F)
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_PROP), 0x0D, 0x07,  // VS CMD, OID=0x0D, len=7
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00  // SIM Slot 1
        });
        byte[] rsp = nciRecvRsp(1000);
        if (rsp != null) {
            Log.i(TAG, "Samsung SIM Slot RSP: " + bytesToHex(rsp));
        } else {
            Log.w(TAG, "Samsung SIM Slot: no response (trying SET_CONFIG variant)");
            // Alternative: SET_CONFIG with Samsung param ID 0xA0EC (SIM selection)
            nciSend(new byte[]{
                (byte)(MT_CMD | GID_CORE), OID_CORE_SET_CONFIG, 0x07,
                0x01,  // 1 param
                (byte) 0xA0, (byte) 0xEC, 0x03, 0x01, 0x00, 0x00  // SIM Slot = 1
            });
            rsp = nciRecvRsp(1000);
            if (rsp != null) {
                Log.i(TAG, "Samsung SIM Slot (SET_CONFIG) RSP: " + bytesToHex(rsp));
            } else {
                Log.w(TAG, "Samsung SIM Slot SET_CONFIG: no response either, continuing");
            }
        }
    }

    private void nciNfceeDiscover() throws IOException, InterruptedException {
        // NFCEE_DISCOVER CMD: enable NFCEE discovery (like Android standard stack)
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_NFCEE), 0x00, 0x01,
            0x01  // Enable NFCEE discovery
        });
        byte[] rsp = nciRecvRsp(2000);
        if (rsp != null) {
            Log.i(TAG, "NFCEE_DISCOVER RSP: " + bytesToHex(rsp));
            int numNfcee = (rsp.length > 4) ? (rsp[4] & 0xFF) : 0;
            Log.i(TAG, "NFCEE count: " + numNfcee);
        }

        // Wait for NFCEE_DISCOVER_NTF (may come multiple times)
        for (int i = 0; i < 3; i++) {
            byte[] ntf = nciRecv(1000);
            if (ntf == null) break;
            Log.i(TAG, "NFCEE_DISCOVER_NTF[" + i + "]: " + bytesToHex(ntf));
            int nfceeId = (ntf.length > 3) ? (ntf[3] & 0xFF) : -1;
            int nfceeSt = (ntf.length > 4) ? (ntf[4] & 0xFF) : -1;
            Log.i(TAG, "  NFCEE ID=0x" + Integer.toHexString(nfceeId) +
                       " status=" + nfceeSt);

            // If NFCEE found, enable it
            if (nfceeId > 0) {
                nciSend(new byte[]{
                    (byte)(MT_CMD | GID_NFCEE), 0x01, 0x02,
                    (byte) nfceeId, 0x01  // NFCEE_MODE_SET: Enable
                });
                byte[] modeRsp = nciRecvRsp(2000);
                if (modeRsp != null) {
                    Log.i(TAG, "NFCEE_MODE_SET RSP (ID=" + nfceeId + "): " + bytesToHex(modeRsp));
                }
            }
        }
    }

    private boolean nciSetRouting() throws IOException, InterruptedException {
        // Route NFC-A Listen to DH using technology + protocol routing.
        // This tells the NFCC to activate Listen A and route it to the host.
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), 0x01, 0x11,
            0x00,       // More = 0 (last message)
            0x03,       // 3 routing entries
            // Tech-based: NFC-A → DH (all power states)
            0x00, 0x03, 0x00, 0x3F, 0x00,
            // Protocol-based: ISO-DEP → DH
            0x01, 0x03, 0x00, 0x3F, 0x04,
            // Protocol-based: MIFARE Classic (Samsung 0x81) → DH
            0x01, 0x03, 0x00, 0x3F, (byte) 0x81
        });
        byte[] rsp = nciRecvRsp(3000);
        if (rsp != null) {
            Log.i(TAG, "SET_ROUTING RSP: " + bytesToHex(rsp));
        } else {
            Log.w(TAG, "SET_ROUTING: no response");
        }
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciDiscoverMap() throws IOException, InterruptedException {
        // Map protocols to Frame interface for Listen modes
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), OID_RF_DISCOVER_MAP, 0x0A,
            0x03,
            0x04, 0x01, 0x02,  // ISO-DEP Poll → ISO-DEP interface
            0x04, 0x02, 0x01,  // ISO-DEP Listen → Frame interface
            0x02, 0x02, 0x01   // NFC-DEP Listen → Frame interface
        });
        byte[] rsp = nciRecvRsp(2000);
        if (rsp != null) {
            Log.d(TAG, "DISCOVER_MAP RSP: " + bytesToHex(rsp));
        } else {
            Log.e(TAG, "DISCOVER_MAP: no response (timeout)");
        }
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciDiscover() throws IOException, InterruptedException {
        // Listen-only: no Poll (avoids RF field collision with external reader).
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), OID_RF_DISCOVER, 0x03,
            0x01,
            (byte) 0x80, 0x01  // NFC-A Passive Listen only, frequency 1
        });
        byte[] rsp = nciRecv(500);
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciDiscoverFull() throws IOException, InterruptedException {
        // Full discovery like Android standard stack:
        // Poll A + Listen A + Samsung MIFARE Listen (0x81)
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), OID_RF_DISCOVER, 0x07,
            0x03,
            0x00, 0x01,         // NFC-A Passive Poll, freq 1
            (byte) 0x80, 0x01,  // NFC-A Passive Listen, freq 1
            (byte) 0x81, 0x01   // Samsung MIFARE Listen (NFA_PROPRIETARY_CFG), freq 1
        });
        byte[] rsp = nciRecvRsp(1000);
        if (rsp != null) {
            Log.i(TAG, "DISCOVER RSP: " + bytesToHex(rsp));
        }
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciSetMinimalRouting() throws IOException, InterruptedException {
        // Minimal routing like standard stack: 2 TLVs, 10 bytes total
        // 1. Tech NFC-A → DH (all power states)
        // 2. Protocol ISO-DEP (0x04) → DH
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), 0x01, 0x0C,
            0x00,       // More = 0
            0x02,       // 2 routing entries
            0x00, 0x03, 0x00, 0x3F, 0x00,  // Tech NFC-A → DH
            0x01, 0x03, 0x00, 0x3F, 0x04   // Protocol ISO-DEP → DH
        });
        byte[] rsp = nciRecvRsp(3000);
        if (rsp != null) {
            Log.i(TAG, "SET_ROUTING (minimal) RSP: " + bytesToHex(rsp));
        }
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private boolean nciDiscoverStandard() throws IOException, InterruptedException {
        // Standard stack discovery: Poll A, B, F + Listen A, B, F
        // UICC_LISTEN_TECH_MASK=0x07 → A(0x80) + B(0x81) + F(0x82)
        // POLLING_TECH_MASK=0xEF → A(0x00) + B(0x01) + F212(0x02) + F424(0x03) + V(0x06) + ...
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), OID_RF_DISCOVER, 0x0D,
            0x06,
            0x00, 0x01,         // NFC-A Passive Poll
            0x01, 0x01,         // NFC-B Passive Poll
            0x02, 0x01,         // NFC-F 212 Passive Poll
            (byte) 0x80, 0x01,  // NFC-A Passive Listen
            (byte) 0x81, 0x01,  // NFC-B Passive Listen
            (byte) 0x82, 0x01   // NFC-F Passive Listen
        });
        byte[] rsp = nciRecvRsp(1000);
        if (rsp != null) {
            Log.i(TAG, "DISCOVER (standard) RSP: " + bytesToHex(rsp));
        }
        return rsp != null && rsp.length >= 4 && rsp[3] == NCI_STATUS_OK;
    }

    private void nciPrediscover() throws IOException, InterruptedException {
        // Send 'P' command to relay, which calls HAL prediscover()
        nfcOut.write('P');
        nfcOut.flush();
        // Read response: 'P' + status byte
        long deadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < deadline) {
            if (nfcIn.available() > 0) {
                int tag = nfcIn.read();
                if (tag == 'P') {
                    int status = nfcIn.read();
                    Log.i(TAG, "prediscover() status: " + status);
                    return;
                } else if (tag == 'D') {
                    int h0 = nfcIn.read();
                    int h1 = nfcIn.read();
                    int plen = nfcIn.read();
                    for (int i = 0; i < plen; i++) nfcIn.read();
                    Log.d(TAG, "prediscover: skipped data (" + (3 + plen) + "B)");
                } else if (tag == 'E') {
                    nfcIn.read(); nfcIn.read(); // skip event bytes
                } else if (tag == 'L') {
                    // Log line — read until newline
                    StringBuilder sb = new StringBuilder();
                    int ch;
                    while ((ch = nfcIn.read()) != '\n' && ch >= 0) sb.append((char) ch);
                    Log.d(TAG, "[relay] " + sb.toString());
                }
            } else {
                Thread.sleep(50);
            }
        }
        Log.w(TAG, "prediscover() timeout");
    }

    private void nciDeactivate() throws IOException, InterruptedException {
        // RF_DEACTIVATE_CMD: type=0 (Idle Mode)
        nciSend(new byte[]{
            (byte)(MT_CMD | GID_RF), 0x06, 0x01,
            0x00  // Deactivate to Idle
        });
        byte[] rsp = nciRecvRsp(1000);
        if (rsp != null) {
            Log.i(TAG, "DEACTIVATE RSP: " + bytesToHex(rsp));
        }
    }

    private void nciSetIsoDepListenParams() throws IOException, InterruptedException {
        // Configure ISO-DEP (Type 4 tag) listen parameters
        // This may trigger a different CLIF path than raw NFC-A Listen
        byte[] cfg = new byte[]{
            (byte)(MT_CMD | GID_CORE), OID_CORE_SET_CONFIG, 0x00,
            0x03,
            // LB_SENSB_INFO (0x38) = Sensb_Info for Listen B
            0x38, 0x01, 0x00,
            // LI_A_RATS_TC1 (0x58) = ATS T(C)1 byte
            0x58, 0x01, 0x50,  // TA=0, TB=1, TC=0 → supports 106kbps only
            // LI_A_HIST_BY (0x59) = ATS Historical bytes
            0x59, 0x04, 0x68, 0x65, 0x78, 0x61  // "hexa"
        };
        cfg[2] = (byte)(cfg.length - 3);
        nciSend(cfg);
        byte[] rsp = nciRecv(500);
        if (rsp != null) {
            Log.i(TAG, "SET_CONFIG ISO-DEP Listen: " + bytesToHex(rsp));
        }
    }

    private void probeClifSak() throws IOException, InterruptedException {
        // Samsung vendor GET_RFREG (GID=0x0F, OID=0x21)
        // Try different parameter formats to read CLIF registers

        // Format 1: No params
        Log.i(TAG, "=== GET_RFREG (no params) ===");
        byte[] r1 = nciSendRecv(new byte[]{(byte)0x2F, 0x21, 0x00}, 500);
        if (r1 != null) Log.i(TAG, "GET_RFREG(): " + bytesToHex(r1));

        // Format 2: Technology mode byte (0x00 = NFC-A)
        Log.i(TAG, "=== GET_RFREG (mode=0 NFC-A) ===");
        byte[] r2 = nciSendRecv(new byte[]{(byte)0x2F, 0x21, 0x01, 0x00}, 500);
        if (r2 != null) Log.i(TAG, "GET_RFREG(0): " + bytesToHex(r2));

        // Format 3: Mode=0x80 (Listen-A)
        Log.i(TAG, "=== GET_RFREG (mode=0x80 Listen-A) ===");
        byte[] r3 = nciSendRecv(new byte[]{(byte)0x2F, 0x21, 0x01, (byte)0x80}, 500);
        if (r3 != null) Log.i(TAG, "GET_RFREG(80): " + bytesToHex(r3));

        // Format 4: Register address range (try CLIF base offsets)
        // NXP CLIF registers: 0x00-0xFF typically
        for (int reg = 0; reg < 8; reg++) {
            byte[] rsp = nciSendRecv(new byte[]{(byte)0x2F, 0x21, 0x02, (byte)reg, 0x01}, 300);
            if (rsp != null && rsp.length > 4) {
                Log.i(TAG, "GET_RFREG(reg=" + reg + "): " + bytesToHex(rsp));
            }
        }

        // Try Samsung proprietary register read with different OIDs
        // OID 0x03 might be GET_CONFIG_PROP
        Log.i(TAG, "=== VS GET_CONFIG_PROP (OID 0x03) ===");
        byte[] r4 = nciSendRecv(new byte[]{(byte)0x2F, 0x03, 0x01, 0x00}, 500);
        if (r4 != null) Log.i(TAG, "VS_GET(03): " + bytesToHex(r4));

        // Try reading the SAK via NCI standard GET_CONFIG
        Log.i(TAG, "=== NCI GET_CONFIG(LA_SEL_INFO) ===");
        byte[] r5 = nciSendRecv(new byte[]{0x20, 0x03, 0x02, 0x01, 0x32}, 500);
        if (r5 != null) Log.i(TAG, "GET_CONFIG(SEL_INFO): " + bytesToHex(r5));
    }

    private void hotPatchClifSak(byte targetSak) throws IOException, InterruptedException {
        // After RF_DISCOVER, try to hot-patch the CLIF SAK register
        // using Samsung vendor SET_RFREG commands

        Log.i(TAG, "=== HOT-PATCH CLIF SAK to 0x" + Integer.toHexString(targetSak & 0xFF) + " ===");

        // Method 1: Samsung VS SET_RFREG (OID 0x06) with mode + SAK value
        for (int mode = 0; mode < 4; mode++) {
            byte[] rsp = nciSendRecv(new byte[]{
                (byte)0x2F, 0x06, 0x03,
                (byte)mode, 0x32, targetSak  // mode, param_id=LA_SEL_INFO, value
            }, 300);
            if (rsp != null) {
                Log.i(TAG, "SET_RFREG(mode=" + mode + ",SAK): " + bytesToHex(rsp));
                if (rsp.length >= 4 && rsp[3] == 0x00) {
                    Log.i(TAG, "*** SET_RFREG mode " + mode + " accepted!");
                }
            }
        }

        // Method 2: Try Samsung proprietary SET_CONFIG with SAK param
        // Samsung may use vendor-specific config IDs (0xA0xx range)
        byte[] r2 = nciSendRecv(new byte[]{
            0x20, 0x02, 0x04, 0x01,
            (byte)0xA0, 0x01, 0x01, targetSak  // Vendor config 0xA001 = SAK?
        }, 300);
        if (r2 != null) Log.i(TAG, "VS_SET_CONFIG(A001,SAK): " + bytesToHex(r2));

        // Method 3: Try SET_CONFIG(LA_SEL_INFO) again after discovery
        byte[] r3 = nciSendRecv(new byte[]{
            0x20, 0x02, 0x04, 0x01,
            0x32, 0x01, targetSak
        }, 300);
        if (r3 != null) Log.i(TAG, "SET_CONFIG(SEL_INFO) post-disc: " + bytesToHex(r3));

        // Verify what SAK the NFCC thinks it has
        byte[] r4 = nciSendRecv(new byte[]{0x20, 0x03, 0x02, 0x01, 0x32}, 500);
        if (r4 != null) Log.i(TAG, "GET_CONFIG(SEL_INFO) verify: " + bytesToHex(r4));
    }

    private void probeRfregUpdate() throws IOException, InterruptedException {
        // The rfreg update sequence is: STOP_RFREG → SET_RFREG (per block) → START_RFREG
        // OID 0x11 = STOP_RFREG, OID 0x06 = SET_RFREG, OID 0x10 = START_RFREG

        // Step 1: STOP current rfreg
        Log.i(TAG, "=== STOP_RFREG (OID 0x11) ===");
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x11, 0x00});
        byte[] stopRsp = nciRecvRsp(500);
        if (stopRsp != null) Log.i(TAG, "STOP_RFREG: " + bytesToHex(stopRsp));

        // Step 2: Try SET_RFREG with first block from rfreg.bin
        // Block 0 raw (37B): C0 9E 00 80 C0 07 4C 00 C4 8F E2 E2 E2 28 02 04
        //                     00 00 01 83 80 F2 FF 00 04 06 00 00 00 00 AC 00
        //                     00 80 40 00 00
        // Try sending the full 37-byte block as OID 0x06 payload
        byte[] block0 = new byte[]{
            (byte)0xC0, (byte)0x9E, 0x00, (byte)0x80, (byte)0xC0, 0x07,
            0x4C, 0x00, (byte)0xC4, (byte)0x8F, (byte)0xE2, (byte)0xE2,
            (byte)0xE2, 0x28, 0x02, 0x04, 0x00, 0x00, 0x01, (byte)0x83,
            (byte)0x80, (byte)0xF2, (byte)0xFF, 0x00, 0x04, 0x06, 0x00,
            0x00, 0x00, 0x00, (byte)0xAC, 0x00, 0x00, (byte)0x80, 0x40,
            0x00, 0x00
        };
        Log.i(TAG, "=== SET_RFREG full block (37B) ===");
        byte[] cmd1 = new byte[3 + block0.length];
        cmd1[0] = (byte)(MT_CMD | GID_PROP);
        cmd1[1] = 0x06;
        cmd1[2] = (byte) block0.length;
        System.arraycopy(block0, 0, cmd1, 3, block0.length);
        nciSend(cmd1);
        byte[] r1 = nciRecvRsp(500);
        if (r1 != null) Log.i(TAG, "SET_RFREG(block): " + bytesToHex(r1));

        // Try just the payload after the 6-byte C09E marker (31B)
        byte[] payload0 = new byte[31];
        System.arraycopy(block0, 6, payload0, 0, 31);
        Log.i(TAG, "=== SET_RFREG payload only (31B) ===");
        byte[] cmd2 = new byte[3 + payload0.length];
        cmd2[0] = (byte)(MT_CMD | GID_PROP);
        cmd2[1] = 0x06;
        cmd2[2] = (byte) payload0.length;
        System.arraycopy(payload0, 0, cmd2, 3, payload0.length);
        nciSend(cmd2);
        byte[] r2 = nciRecvRsp(500);
        if (r2 != null) Log.i(TAG, "SET_RFREG(payload): " + bytesToHex(r2));

        // Try with mode byte prefix: mode + block
        Log.i(TAG, "=== SET_RFREG mode=0 + block ===");
        byte[] cmd3 = new byte[4 + block0.length];
        cmd3[0] = (byte)(MT_CMD | GID_PROP);
        cmd3[1] = 0x06;
        cmd3[2] = (byte)(block0.length + 1);
        cmd3[3] = 0x00; // mode/index = 0
        System.arraycopy(block0, 0, cmd3, 4, block0.length);
        nciSend(cmd3);
        byte[] r3 = nciRecvRsp(500);
        if (r3 != null) Log.i(TAG, "SET_RFREG(mode0+block): " + bytesToHex(r3));

        // Step 3: START_RFREG to apply whatever we sent
        Log.i(TAG, "=== START_RFREG (OID 0x10) ===");
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x10, 0x00});
        byte[] startRsp = nciRecvRsp(500);
        if (startRsp != null) Log.i(TAG, "START_RFREG: " + bytesToHex(startRsp));

        // Drain any async NTFs
        for (int i = 0; i < 3; i++) {
            byte[] ntf = nciRecv(300);
            if (ntf != null) Log.i(TAG, "rfreg async[" + i + "]: " + bytesToHex(ntf));
            else break;
        }

        notify("rfreg probe done");
    }

    private void probeProprietaryOids() throws IOException, InterruptedException {
        // OID 0x06 = likely GET_RFREG - try different param formats
        Log.i(TAG, "=== Probing OID 0x06 (GET_RFREG?) with various params ===");

        // Try: 1 byte (mode index)
        for (int mode = 0; mode < 16; mode++) {
            nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x06, 0x01, (byte) mode});
            byte[] rsp = nciRecv(300);
            if (rsp != null && rsp.length > 4) {
                Log.i(TAG, String.format("GET_RFREG mode=%d → %s", mode, bytesToHex(rsp)));
                if ((rsp[3] & 0xFF) == 0) {
                    notify(String.format("RFREG mode %d: OK! %dB", mode, rsp.length));
                }
            }
        }

        // Try: 2 bytes (mode + sub-index)
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x06, 0x02, 0x00, 0x00});
        byte[] r1 = nciRecv(300);
        if (r1 != null) Log.i(TAG, "GET_RFREG(0,0): " + bytesToHex(r1));

        // Try: format matching rfreg.bin block header (C0 9E)
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x06, 0x02, (byte) 0xC0, (byte) 0x9E});
        byte[] r2 = nciRecv(300);
        if (r2 != null) Log.i(TAG, "GET_RFREG(C0,9E): " + bytesToHex(r2));

        // Try: 4-byte register address (0x40020040 from rfreg.bin)
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x06, 0x04,
            0x40, 0x00, 0x20, 0x40});
        byte[] r3 = nciRecv(300);
        if (r3 != null) Log.i(TAG, "GET_RFREG(40002040): " + bytesToHex(r3));

        // Little-endian variant
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x06, 0x04,
            0x40, 0x20, 0x00, 0x40});
        byte[] r4 = nciRecv(300);
        if (r4 != null) Log.i(TAG, "GET_RFREG(40200040): " + bytesToHex(r4));

        Log.i(TAG, "=== Probing OIDs 0x10-0x12 ===");
        for (int oid = 0x10; oid <= 0x12; oid++) {
            nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), (byte) oid, 0x00});
            byte[] rsp = nciRecv(500);
            if (rsp != null) {
                Log.i(TAG, String.format("OID 0x%02X (empty): %s", oid, bytesToHex(rsp)));
            }
            // Drain any async NTF
            byte[] ntf = nciRecv(200);
            if (ntf != null) Log.i(TAG, String.format("OID 0x%02X async: %s", oid, bytesToHex(ntf)));
        }

        // CORE_RESET to clean up state after probing
        Log.i(TAG, "=== CORE_RESET after probing ===");
        nciSend(new byte[]{(byte)(MT_CMD | GID_CORE), OID_CORE_RESET, 0x01, 0x00});
        byte[] resetRsp = nciRecv(1000);
        if (resetRsp != null) Log.i(TAG, "RESET RSP: " + bytesToHex(resetRsp));
        // Drain CORE_INIT_RSP and notifications from reset
        for (int i = 0; i < 5; i++) {
            byte[] extra = nciRecv(500);
            if (extra != null) Log.i(TAG, "post-RESET[" + i + "]: " + bytesToHex(extra));
            else break;
        }
        // Re-init after reset
        nciSend(new byte[]{(byte)(MT_CMD | GID_CORE), OID_CORE_INIT, 0x00});
        byte[] initRsp = nciRecv(1000);
        if (initRsp != null) Log.i(TAG, "INIT RSP: " + bytesToHex(initRsp));
    }

    private void trySamsungMifareLegacy() throws IOException, InterruptedException {
        // OID 0x1A returned OK with param 0x01 - try it as MIFARE Legacy Enable
        Log.i(TAG, "=== Enabling MIFARE Legacy (OID 0x1A, param=0x01) ===");
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x1A, 0x01, 0x01});
        byte[] rsp = nciRecv(500);
        if (rsp != null) {
            Log.i(TAG, "MF_LEG_EN RSP: " + bytesToHex(rsp));
            notify("MF_LEG_EN: " + ((rsp.length >= 4 && rsp[3] == 0) ? "OK" : "FAIL"));
        }

        // Also try OID 0x10 and 0x11 (START/STOP RFREG?)
        Log.i(TAG, "=== Try START_RFREG (OID 0x10) ===");
        nciSend(new byte[]{(byte)(MT_CMD | GID_PROP), 0x10, 0x00});
        byte[] r10 = nciRecv(500);
        if (r10 != null) Log.i(TAG, "START_RFREG RSP: " + bytesToHex(r10));
    }

    private void dataLoop() throws IOException, InterruptedException {
        while (running) {
            byte[] msg = nciRecv(0);
            if (msg == null) continue;

            Log.d(TAG, "dataLoop RX: " + bytesToHex(msg));
            int mt  = msg[0] & MT_MASK;
            int gid = msg[0] & GID_MASK;
            int oid = msg[1] & 0x3F;

            // NCI DATA message (MT=0x00) — ISO-DEP APDU from reader
            if (mt == MT_DATA) {
                if (msg.length < 4) continue;
                // NCI DATA: [ConnID|MT|PBF] [RFU] [Len] [payload...]
                // Payload = the full APDU (Samsung doesn't use credit byte here)
                byte[] apdu = Arrays.copyOfRange(msg, 3, msg.length);
                int apduLen = apdu.length;
                Log.i(TAG, "ISO-DEP DATA (" + apduLen + "B): " + bytesToHex(apdu));
                if (callback != null) callback.onDataExchange("RX", apdu, apduLen);

                byte[] apduResp = handleIsodepApdu(apdu, apduLen);
                if (apduResp != null) {
                    sendDataPacket(apduResp, apduResp.length);
                    if (callback != null) callback.onDataExchange("TX", apduResp, apduResp.length);
                    Log.i(TAG, "APDU response (" + apduResp.length + "B): " + bytesToHex(apduResp));
                } else {
                    // Try MifareEmulator as fallback
                    MifareEmulator.Response resp = emulator.process(apdu, apduLen);
                    if (resp.length != 0) {
                        int absLen = Math.abs(resp.length);
                        sendDataPacket(resp.data, absLen);
                        if (callback != null) callback.onDataExchange("TX", resp.data, absLen);
                    }
                }
                continue;
            }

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
                Log.i(TAG, "RF_DATA_NTF (" + dataLen + "B): " + bytesToHex(cmdData));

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

            // RF_FIELD_INFO_NTF (OID 0x07)
            if (mt == MT_NTF && gid == GID_RF && oid == 0x07) {
                int fieldStatus = (msg.length > 3) ? (msg[3] & 0xFF) : -1;
                String fieldStr = (fieldStatus == 0) ? "OFF" : (fieldStatus == 1) ? "ON" : "?";
                Log.i(TAG, "RF_FIELD_INFO: external field " + fieldStr);
                notify("RF field: " + fieldStr);
                continue;
            }

            // RF_DISCOVER_NTF (OID 0x03) — remote tag discovered
            if (mt == MT_NTF && gid == GID_RF && oid == 0x03) {
                Log.i(TAG, "DISCOVER_NTF: " + bytesToHex(msg));
                notify("Tag discovered!");
                continue;
            }

            Log.d(TAG, "Unhandled NCI: MT=" + Integer.toHexString(mt)
                + " GID=" + Integer.toHexString(gid)
                + " OID=" + Integer.toHexString(oid)
                + " len=" + msg.length);
        }
    }

    private byte[] handleIsodepApdu(byte[] data, int len) {
        if (len < 2) return null;

        // ISO-DEP I-block: first byte has format 0000 xxxx (I-block)
        // The APDU starts at the first byte if no PCB, or after PCB+CID
        // In NCI, the RF_DATA payload IS the APDU (NCI handles ISO-DEP framing)

        int cla = data[0] & 0xFF;
        int ins = (len > 1) ? (data[1] & 0xFF) : 0;

        // SELECT command (INS=0xA4)
        if (ins == 0xA4 && len >= 5) {
            int p1 = data[2] & 0xFF;
            int p2 = data[3] & 0xFF;
            int lc = data[4] & 0xFF;
            StringBuilder aidHex = new StringBuilder();
            for (int i = 5; i < 5 + lc && i < len; i++) {
                aidHex.append(String.format("%02X", data[i]));
            }
            Log.i(TAG, "APDU: SELECT AID=" + aidHex + " P1=" + p1 + " P2=" + p2);
            notify("APDU: SELECT " + aidHex);

            String aid = aidHex.toString();
            Log.i(TAG, "APDU: accepting SELECT " + aid);
            notify("SELECT " + aid + " → OK");

            // Build FCI (File Control Information) response for SELECT
            // FCI template: 6F <len> [ 84 <aid_len> <aid> ] [ A5 <len> <proprietary> ]
            byte[] aidBytes = new byte[lc];
            System.arraycopy(data, 5, aidBytes, 0, lc);

            // DF Name (tag 84) = the AID
            byte[] dfName = new byte[2 + lc];
            dfName[0] = (byte)0x84;
            dfName[1] = (byte)lc;
            System.arraycopy(aidBytes, 0, dfName, 2, lc);

            // Proprietary data (tag A5): minimal — just FCI issuer discretionary (tag BF0C)
            byte[] propData = new byte[]{
                (byte)0xA5, 0x04,
                (byte)0xBF, 0x0C, 0x01, 0x00  // empty issuer discretionary
            };

            // FCI template (tag 6F)
            int fciDataLen = dfName.length + propData.length;
            byte[] fci = new byte[2 + fciDataLen + 2]; // 6F + len + data + 90 00
            int pos = 0;
            fci[pos++] = 0x6F;
            fci[pos++] = (byte)fciDataLen;
            System.arraycopy(dfName, 0, fci, pos, dfName.length);
            pos += dfName.length;
            System.arraycopy(propData, 0, fci, pos, propData.length);
            pos += propData.length;
            fci[pos++] = (byte)0x90;
            fci[pos++] = (byte)0x00;

            Log.i(TAG, "FCI response (" + pos + "B): " + bytesToHex(Arrays.copyOf(fci, pos)));
            return Arrays.copyOf(fci, pos);
        }

        // GET DATA (INS=0xCA)
        if (ins == 0xCA) {
            int p1 = data[2] & 0xFF;
            int p2 = data[3] & 0xFF;
            Log.i(TAG, "APDU: GET DATA P1=" + String.format("%02X", p1) + " P2=" + String.format("%02X", p2));
            notify("APDU: GET DATA " + String.format("%02X%02X", p1, p2));
            // GET DATA 7F68 = Card Production Life Cycle Data Object
            // Respond with minimal FCI-like TLV + 90 00
            if (p1 == 0x7F && p2 == 0x68) {
                Log.i(TAG, "APDU: responding to GET DATA 7F68 with minimal CPLC");
                return new byte[]{
                    (byte)0x7F, (byte)0x68, (byte)0x00,  // empty constructed DO
                    (byte)0x90, (byte)0x00
                };
            }
            // Other GET DATA — respond 90 00 with empty data for discovery
            return new byte[]{(byte)0x90, (byte)0x00};
        }

        // READ BINARY (INS=0xB0)
        if (ins == 0xB0) {
            int p1 = data[2] & 0xFF;
            int p2 = data[3] & 0xFF;
            int le = (len > 4) ? (data[4] & 0xFF) : 0;
            Log.i(TAG, "APDU: READ BINARY P1=" + String.format("%02X", p1) +
                " P2=" + String.format("%02X", p2) + " Le=" + le);
            notify("READ BINARY " + String.format("%02X%02X", p1, p2) + " Le=" + le);
            // Return empty + 90 00 for discovery
            return new byte[]{(byte)0x90, (byte)0x00};
        }

        // READ RECORD (INS=0xB2)
        if (ins == 0xB2) {
            int p1 = data[2] & 0xFF;
            int p2 = data[3] & 0xFF;
            int le = (len > 4) ? (data[4] & 0xFF) : 0;
            Log.i(TAG, "APDU: READ RECORD rec=" + p1 + " SFI=" + ((p2 >> 3) & 0x1F) +
                " Le=" + le);
            notify("READ RECORD rec=" + p1 + " SFI=" + ((p2 >> 3) & 0x1F) + " Le=" + le);
            // Return empty + 90 00 for discovery
            return new byte[]{(byte)0x90, (byte)0x00};
        }

        // Any other APDU-like command (CLA looks like ISO 7816)
        if ((cla & 0xF0) == 0x00 || (cla & 0xF0) == 0x80 || (cla & 0xF0) == 0x90) {
            Log.i(TAG, "APDU: CLA=" + String.format("%02X", cla) + " INS=" + String.format("%02X", ins) +
                " full=" + bytesToHex(data));
            notify("APDU: " + String.format("%02X %02X", cla, ins));

            // PIV GET DATA (expanded) INS=0xCB, P1P2=3FFF
            if (ins == 0xCB && len >= 10) {
                int p1 = data[2] & 0xFF;
                int p2 = data[3] & 0xFF;
                // Extract tag from TLV: 5C 03 5F C1 xx
                int tag = 0;
                if (len >= 10 && data[5] == 0x5C && data[6] == 0x03) {
                    tag = ((data[7] & 0xFF) << 16) | ((data[8] & 0xFF) << 8) | (data[9] & 0xFF);
                }
                Log.i(TAG, "PIV GET DATA tag=0x" + String.format("%06X", tag));
                notify("PIV GET DATA 0x" + String.format("%06X", tag));

                // 5FC102 = CHUID — the critical one for access control
                if (tag == 0x5FC102) {
                    byte[] uid = emulator.getUid();
                    // Build minimal CHUID: FASC-N (tag 30) + GUID (tag 34) + expiry (tag 35)
                    // GUID = our badge UID padded to 16 bytes
                    byte[] guid = new byte[16];
                    System.arraycopy(uid, 0, guid, 0, Math.min(uid.length, 16));
                    // FASC-N = 25 bytes, all zeros (placeholder)
                    byte[] fascn = new byte[25];
                    // Expiry date = "20301231" (YYYYMMDD)
                    byte[] expiry = new byte[]{0x32,0x30,0x33,0x30,0x31,0x32,0x33,0x31};
                    // TLV: 30 19 <fascn> 34 10 <guid> 35 08 <expiry> + wrapping 53
                    int chuidLen = 2 + fascn.length + 2 + guid.length + 2 + expiry.length;
                    byte[] chuid = new byte[2 + chuidLen + 2]; // tag 53 + len + data + 90 00
                    int pos = 0;
                    chuid[pos++] = 0x53;
                    chuid[pos++] = (byte) chuidLen;
                    chuid[pos++] = 0x30;
                    chuid[pos++] = (byte) fascn.length;
                    System.arraycopy(fascn, 0, chuid, pos, fascn.length);
                    pos += fascn.length;
                    chuid[pos++] = 0x34;
                    chuid[pos++] = (byte) guid.length;
                    System.arraycopy(guid, 0, chuid, pos, guid.length);
                    pos += guid.length;
                    chuid[pos++] = 0x35;
                    chuid[pos++] = (byte) expiry.length;
                    System.arraycopy(expiry, 0, chuid, pos, expiry.length);
                    pos += expiry.length;
                    // Append 90 00
                    byte[] resp = new byte[pos + 2];
                    System.arraycopy(chuid, 0, resp, 0, pos);
                    resp[pos] = (byte) 0x90;
                    resp[pos + 1] = (byte) 0x00;
                    Log.i(TAG, "PIV CHUID response (" + resp.length + "B): " + bytesToHex(resp));
                    return resp;
                }

                // 5FC10A = Card Capability Container
                if (tag == 0x5FC10A) {
                    // Minimal CCC: just version + card ID
                    byte[] ccc = new byte[]{
                        (byte)0x53, 0x04,       // tag 53, len 4
                        (byte)0xF0, 0x02,       // card identifier tag
                        0x00, 0x00,             // minimal
                        (byte)0x90, (byte)0x00
                    };
                    Log.i(TAG, "PIV CCC response");
                    return ccc;
                }

                // Other PIV tags — 6A 82 (not found, non-critical)
                return new byte[]{(byte)0x6A, (byte)0x82};
            }

            // Respond 90 00 for other commands
            return new byte[]{(byte)0x90, (byte)0x00};
        }

        // Not an APDU — let MifareEmulator handle it
        return null;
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
        return nciRecvInternal(timeoutMs, false);
    }

    private byte[] nciRecvRsp(int timeoutMs) throws IOException, InterruptedException {
        return nciRecvInternal(timeoutMs, true);
    }

    private byte[] nciSendRecv(byte[] cmd, int timeoutMs) throws IOException, InterruptedException {
        int expectedGid = cmd[0] & 0x0F;
        int expectedOid = cmd[1] & 0x3F;
        nciSend(cmd);
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            byte[] rsp = nciRecvInternal((int)(deadline - System.currentTimeMillis()), true);
            if (rsp == null) return null;
            int rspMt = rsp[0] & MT_MASK;
            int rspGid = rsp[0] & 0x0F;
            int rspOid = rsp[1] & 0x3F;
            if (rspMt == MT_RSP && rspGid == expectedGid && rspOid == expectedOid) {
                return rsp;
            }
            Log.w(TAG, "Stale RSP (expected GID=" + expectedGid + " OID=" + expectedOid +
                       ", got GID=" + rspGid + " OID=" + rspOid + "): " + bytesToHex(rsp));
        }
        return null;
    }

    private byte[] nciRecvInternal(int timeoutMs, boolean skipNtf) throws IOException, InterruptedException {
        long deadline = timeoutMs > 0 ? System.currentTimeMillis() + timeoutMs : Long.MAX_VALUE;
        while (running) {
            int marker = readByteWithTimeout(deadline);
            if (marker < 0) return null;
            if (marker == 'D') {
                byte[] frame = readNciFrame();
                if (frame != null && skipNtf && (frame[0] & MT_MASK) == MT_NTF) {
                    Log.i(TAG, "NTF (skipped, waiting RSP): " + bytesToHex(frame));
                    continue;
                }
                return frame;
            } else if (marker == 'E') {
                int ev = readByteBlocking();
                int st = readByteBlocking();
                if (ev < 0 || st < 0) return null;
                Log.d(TAG, "HAL event " + ev + " status " + st);
                if (ev == 0) openCpltSeen = true;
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
                String logLine = sb.toString();
                Log.d(TAG, "[relay] " + logLine);
                if (logLine.contains("ready for NCI frames")) {
                    openCpltSeen = true;
                }
            } else if (marker == 'D') {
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
