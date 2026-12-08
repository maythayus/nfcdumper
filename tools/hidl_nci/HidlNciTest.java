// Full HIDL NFC HAL open + CORE_RESET + CORE_INIT sequence.
// Mirrors what Android NfcService does: open, wait for OPEN_CPLT, CORE_RESET,
// CORE_INIT, coreInitialized().
//
// Precondition: svc nfc disable so the HAL is unclaimed.
// Run:   su -c 'CLASSPATH=/data/local/tmp/hidl.dex app_process / HidlNciTest'

import android.os.HwBinder;
import android.os.HwParcel;
import android.os.IHwBinder;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicInteger;

public class HidlNciTest {
    private static final String INFC_V1_0 = "android.hardware.nfc@1.0::INfc";
    private static final String INFC_V1_1 = "android.hardware.nfc@1.1::INfc";
    private static final String INFC_V1_2 = "android.hardware.nfc@1.2::INfc";
    private static final String CALLBACK_V1_0 = "android.hardware.nfc@1.0::INfcClientCallback";
    private static final String CALLBACK_V1_1 = "android.hardware.nfc@1.1::INfcClientCallback";
    private static final String INSTANCE = "default";

    // INfc transactions
    private static final int TXN_OPEN             = 1;
    private static final int TXN_WRITE            = 2;
    private static final int TXN_CORE_INITIALIZED = 3;
    private static final int TXN_PREDISCOVER      = 4;
    private static final int TXN_CLOSE            = 5;
    private static final int TXN_POWER_CYCLE      = 7;
    private static final int TXN_OPEN_1_1         = 10;

    // Callback transactions
    private static final int CB_SEND_DATA  = 2;
    private static final int CB_SEND_EVENT = 1;
    private static final int CB_SEND_EVENT_1_1 = 3;

    static final AtomicInteger openEvents = new AtomicInteger(0);
    static final AtomicInteger dataPackets = new AtomicInteger(0);

    public static void main(String[] args) throws Exception {
        p("=== HidlNciTest v2 ===");

        IHwBinder halBinder = HwBinder.getService(INFC_V1_2, INSTANCE);
        if (halBinder == null) { p("no service"); return; }
        p("binder: " + halBinder);

        HwBinder callback = new HwBinder() {
            @Override
            public void onTransact(int code, HwParcel request, HwParcel reply, int flags) {
                try {
                    boolean oneway = (flags & 1) != 0;
                    if (code == CB_SEND_EVENT) {
                        request.enforceInterface(CALLBACK_V1_0);
                        int ev = request.readInt32(); int st = request.readInt32();
                        p("[CB-" + code + "] sendEvent event=" + ev + " status=" + st + " oneway=" + oneway);
                        openEvents.incrementAndGet();
                    } else if (code == CB_SEND_EVENT_1_1) {
                        request.enforceInterface(CALLBACK_V1_1);
                        int ev = request.readInt32(); int st = request.readInt32();
                        p("[CB-" + code + "] sendEvent_1_1 event=" + ev + " status=" + st);
                    } else if (code == CB_SEND_DATA) {
                        request.enforceInterface(CALLBACK_V1_0);
                        ArrayList<Byte> data = request.readInt8Vector();
                        StringBuilder sb = new StringBuilder();
                        for (Byte b : data) sb.append(String.format("%02X ", b));
                        p("[CB-" + code + "] sendData (" + data.size() + "B): " + sb.toString().trim());
                        dataPackets.incrementAndGet();
                    } else {
                        p("[CB-" + code + "] UNKNOWN txn");
                    }
                    if (!oneway) { reply.writeStatus(0); reply.send(); }
                } catch (Throwable t) {
                    p("[CB] error: " + t);
                    t.printStackTrace(System.out);
                }
            }
        };

        HwBinder.configureRpcThreadpool(4, false);

        // open(callback)
        {
            HwParcel req = new HwParcel();
            HwParcel reply = new HwParcel();
            req.writeInterfaceToken(INFC_V1_0);
            req.writeStrongBinder(callback);
            halBinder.transact(TXN_OPEN, req, reply, 0);
            reply.verifySuccess();
            int st = reply.readInt32();
            p("open() -> NfcStatus=" + st);
            if (st != 0) { p("open failed, bailing"); return; }
        }

        // Wait for OPEN_CPLT
        p("waiting for OPEN_CPLT event (5s max)...");
        for (int i = 0; i < 50 && openEvents.get() == 0; i++) Thread.sleep(100);
        p("openEvents=" + openEvents.get());

        // Send CORE_RESET_CMD (20 00 01 00 - reset config only, or 01 for reset everything)
        writeNci("CORE_RESET", new byte[]{0x20, 0x00, 0x01, 0x00}, halBinder);
        p("waiting for responses (5s)...");
        for (int i = 0; i < 50 && dataPackets.get() < 2; i++) Thread.sleep(100);
        p("dataPackets=" + dataPackets.get());

        // Send CORE_INIT_CMD (20 01 00)
        writeNci("CORE_INIT", new byte[]{0x20, 0x01, 0x00}, halBinder);
        p("waiting (3s)...");
        Thread.sleep(3000);
        p("dataPackets=" + dataPackets.get());

        // coreInitialized(data)  - signals HAL we're done with init
        {
            HwParcel req = new HwParcel();
            HwParcel reply = new HwParcel();
            req.writeInterfaceToken(INFC_V1_0);
            req.writeInt8Vector(new ArrayList<>());  // empty
            try {
                halBinder.transact(TXN_CORE_INITIALIZED, req, reply, 0);
                reply.verifySuccess();
                int st = reply.readInt32();
                p("coreInitialized() -> NfcStatus=" + st);
            } catch (Throwable t) {
                p("coreInitialized failed: " + t);
            }
        }

        Thread.sleep(2000);

        // close()
        try {
            HwParcel req = new HwParcel();
            HwParcel reply = new HwParcel();
            req.writeInterfaceToken(INFC_V1_0);
            halBinder.transact(TXN_CLOSE, req, reply, 0);
            reply.verifySuccess();
            int st = reply.readInt32();
            p("close() -> NfcStatus=" + st);
        } catch (Throwable t) {
            p("close failed: " + t);
        }

        p("totals: openEvents=" + openEvents.get() + " dataPackets=" + dataPackets.get());
        p("=== done ===");
    }

    static void writeNci(String label, byte[] cmd, IHwBinder halBinder) {
        StringBuilder sb = new StringBuilder();
        for (byte b : cmd) sb.append(String.format("%02X ", b));
        p(">> " + label + ": " + sb.toString().trim());
        try {
            HwParcel req = new HwParcel();
            HwParcel reply = new HwParcel();
            req.writeInterfaceToken(INFC_V1_0);
            ArrayList<Byte> v = new ArrayList<>();
            for (byte b : cmd) v.add(b);
            req.writeInt8Vector(v);
            halBinder.transact(TXN_WRITE, req, reply, 0);
            reply.verifySuccess();
            int n = reply.readInt32();
            p("   write() bytesWritten=" + n);
        } catch (Throwable t) {
            p("   write failed: " + t);
        }
    }

    static void p(String s) {
        System.out.println(s);
        System.out.flush();
    }
}
