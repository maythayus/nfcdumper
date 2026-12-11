// HIDL NCI relay for the Samsung S3NRN82 NFC chip.
//
// Runs under: su -c "CLASSPATH=/data/local/tmp/hidl_nci.dex app_process / HidlNciRelay"
//
// Opens the android.hardware.nfc@1.2::INfc HAL (requires `svc nfc disable` first
// so the HAL is unclaimed), then bridges stdin/stdout to HIDL write()/callback.
//
// stdin  (host -> chip): raw NCI frames. The 3-byte NCI header gives the payload
//                        length in byte[2]; frames are consumed back-to-back.
// stdout (chip -> host): framed packets, one per record:
//                        'D' <nci_frame...>    data packet from HAL callback
//                        'E' <event> <status>  HAL event (e.g. OPEN_CPLT)
//                        'L' <ascii-line> '\n' diagnostic log line
//
// Exit codes: 0 clean shutdown, 2 service lookup failed, 3 open() failed.

import android.os.HwBinder;
import android.os.HwParcel;
import android.os.IHwBinder;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

public class HidlNciRelay {
    private static final String INFC_V1_0 = "android.hardware.nfc@1.0::INfc";
    private static final String INFC_V1_2 = "android.hardware.nfc@1.2::INfc";
    private static final String CALLBACK_V1_0 = "android.hardware.nfc@1.0::INfcClientCallback";
    private static final String CALLBACK_V1_1 = "android.hardware.nfc@1.1::INfcClientCallback";
    private static final String INSTANCE = "default";

    private static final int TXN_OPEN             = 1;
    private static final int TXN_WRITE            = 2;
    private static final int TXN_CORE_INITIALIZED = 3;
    private static final int TXN_PREDISCOVER      = 4;
    private static final int TXN_CLOSE            = 5;

    private static final int CB_SEND_EVENT     = 1;
    private static final int CB_SEND_DATA      = 2;
    private static final int CB_SEND_EVENT_1_1 = 3;

    // NCI_EVENT_OPEN_CPLT = 0, per android.hardware.nfc@1.0::NfcEvent
    private static final int NFC_EVENT_OPEN_CPLT = 0;
    private static final int NFC_EVENT_POST_INIT_CPLT = 2;

    private static IHwBinder halBinder;
    private static OutputStream out;
    private static PrintStream err = System.err;
    private static final Object outLock = new Object();
    private static volatile boolean handshaking = false;
    private static final BlockingQueue<byte[]> handshakeData = new LinkedBlockingQueue<>();
    private static volatile boolean running = true;
    private static final CountDownLatch openCplt = new CountDownLatch(1);
    private static final CountDownLatch postInitCplt = new CountDownLatch(1);

    public static void main(String[] args) throws Exception {
        out = new BufferedOutputStream(System.out, 4096);
        log("relay starting");

        try {
            halBinder = HwBinder.getService(INFC_V1_2, INSTANCE);
        } catch (Throwable t) {
            log("getService failed: " + t);
            System.exit(2);
        }
        if (halBinder == null) { log("getService returned null"); System.exit(2); }
        log("HAL binder: " + halBinder);

        HwBinder callback = new HwBinder() {
            @Override
            public void onTransact(int code, HwParcel request, HwParcel reply, int flags) {
                try {
                    boolean oneway = (flags & 1) != 0;
                    if (code == CB_SEND_EVENT) {
                        request.enforceInterface(CALLBACK_V1_0);
                        int ev = request.readInt32();
                        int st = request.readInt32();
                        log("[cb] event ev=" + ev + " st=" + st + " handshaking=" + handshaking);
                        if (!handshaking) emitEvent(ev, st);
                        if (ev == NFC_EVENT_OPEN_CPLT) openCplt.countDown();
                        if (ev == NFC_EVENT_POST_INIT_CPLT) postInitCplt.countDown();
                    } else if (code == CB_SEND_EVENT_1_1) {
                        request.enforceInterface(CALLBACK_V1_1);
                        int ev = request.readInt32();
                        int st = request.readInt32();
                        log("[cb] event_1_1 ev=" + ev + " st=" + st + " handshaking=" + handshaking);
                        if (!handshaking) emitEvent(ev, st);
                        if (ev == NFC_EVENT_OPEN_CPLT) openCplt.countDown();
                        if (ev == NFC_EVENT_POST_INIT_CPLT) postInitCplt.countDown();
                    } else if (code == CB_SEND_DATA) {
                        request.enforceInterface(CALLBACK_V1_0);
                        ArrayList<Byte> data = request.readInt8Vector();
                        byte[] buf = new byte[data.size()];
                        for (int i = 0; i < buf.length; i++) buf[i] = data.get(i);
                        if (handshaking) {
                            handshakeData.offer(buf);
                        } else {
                            emitData(buf);
                        }
                    } else {
                        log("[cb] unknown txn=" + code);
                    }
                    if (!oneway) { reply.writeStatus(0); reply.send(); }
                } catch (Throwable t) {
                    log("[cb] error: " + t);
                }
            }
        };

        HwParcel req = new HwParcel();
        HwParcel reply = new HwParcel();
        req.writeInterfaceToken(INFC_V1_0);
        req.writeStrongBinder(callback);
        try {
            halBinder.transact(TXN_OPEN, req, reply, 0);
            reply.verifySuccess();
            int st = reply.readInt32();
            log("open() -> " + st);
            if (st != 0) { System.exit(3); }
        } catch (Throwable t) {
            log("open() threw: " + t);
            System.exit(3);
        }

        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override public void run() {
                running = false;
                try {
                    HwParcel cReq = new HwParcel();
                    HwParcel cReply = new HwParcel();
                    cReq.writeInterfaceToken(INFC_V1_0);
                    halBinder.transact(TXN_CLOSE, cReq, cReply, 0);
                    cReply.verifySuccess();
                    log("close() -> " + cReply.readInt32());
                } catch (Throwable ignored) {}
            }
        }));

        // Wait for OPEN_CPLT - the chip is not ready for NCI frames until the
        // HAL has downloaded firmware and signaled completion.
        handshaking = true;
        log("waiting for OPEN_CPLT...");
        if (!openCplt.await(5, TimeUnit.SECONDS)) {
            handshaking = false;
            log("OPEN_CPLT timeout, bailing");
            System.exit(3);
        }
        log("OPEN_CPLT received - performing handshake");

        // Send CORE_RESET(Keep Config) and wait for response
        halWrite(new byte[]{0x20, 0x00, 0x01, 0x00});
        byte[] resetRsp = handshakeData.poll(2, TimeUnit.SECONDS);
        log("CORE_RESET_RSP: " + (resetRsp != null ? resetRsp.length + "B" : "timeout"));

        // Send CORE_INIT and capture the CORE_INIT_RSP
        halWrite(new byte[]{0x20, 0x01, 0x00});
        byte[] initRsp = handshakeData.poll(2, TimeUnit.SECONDS);
        log("CORE_INIT_RSP: " + (initRsp != null ? initRsp.length + "B" : "timeout"));

        // Call coreInitialized with CORE_INIT_RSP payload (skip 3-byte NCI header + 1-byte status)
        // The standard Android NFC stack strips the NCI header and status before calling coreInitialized.
        // Passing the full packet confuses the Samsung HAL's POST_INIT (rfreg loading).
        if (initRsp != null && initRsp.length > 4) {
            int payloadStart = 4; // skip: MT|GID(1) + OID(1) + LEN(1) + STATUS(1)
            int payloadLen = initRsp.length - payloadStart;
            log("coreInitialized payload: " + payloadLen + "B (from " + initRsp.length + "B RSP)");
            ArrayList<Byte> initData = new ArrayList<>(payloadLen);
            for (int i = payloadStart; i < initRsp.length; i++) initData.add(initRsp[i]);
            HwParcel ciReq = new HwParcel();
            HwParcel ciReply = new HwParcel();
            ciReq.writeInterfaceToken(INFC_V1_0);
            ciReq.writeInt8Vector(initData);
            try {
                halBinder.transact(TXN_CORE_INITIALIZED, ciReq, ciReply, 0);
                ciReply.verifySuccess();
                int ciSt = ciReply.readInt32();
                log("coreInitialized() -> " + ciSt);
            } catch (Throwable t) {
                log("coreInitialized() threw: " + t);
            }
        } else {
            log("skipping coreInitialized - no CORE_INIT_RSP (got " +
                (initRsp != null ? initRsp.length + "B" : "null") + ")");
        }

        // Wait for POST_INIT_CPLT event from the HAL.
        // During POST_INIT, the HAL loads rfreg.bin, checks FW version, configures clock etc.
        // Samsung HAL can take 15-25s after firmware flash/recovery operations.
        log("waiting for POST_INIT_CPLT event (up to 30s)...");
        boolean gotPostInit = postInitCplt.await(30, TimeUnit.SECONDS);
        log("POST_INIT_CPLT: " + (gotPostInit ? "received" : "TIMEOUT"));

        // Drain any NCI data the HAL/NFCC sent during POST_INIT
        int extraCount = 0;
        Thread.sleep(200);
        byte[] extra;
        while ((extra = handshakeData.poll()) != null) {
            StringBuilder sb = new StringBuilder();
            for (byte b : extra) sb.append(String.format("%02X ", b & 0xFF));
            log("POST_INIT_DATA[" + extraCount + "] (" + extra.length + "B): " + sb.toString().trim());
            extraCount++;
        }
        log("drained " + extraCount + " POST_INIT data messages");
        handshaking = false;
        log("ready for NCI frames");

        // Read NCI frames from stdin, forward to HAL.
        // Special command bytes (before the NCI 3-byte header):
        //   'P' (0x50) = call prediscover() on the HAL, then emit 'P' + status byte
        java.io.InputStream in = System.in;
        log("stdin initial available=" + in.available());
        byte[] hdr = new byte[3];
        while (running) {
            int first = in.read();
            if (first < 0) { log("stdin EOF"); break; }

            if (first == 'P') {
                // prediscover() request from NciController
                log("calling prediscover()...");
                int pdSt = halPrediscover();
                log("prediscover() -> " + pdSt);
                synchronized (outLock) {
                    out.write('P');
                    out.write(pdSt & 0xFF);
                    out.flush();
                }
                continue;
            }

            // Normal NCI frame: first byte is hdr[0], read remaining 2 header bytes
            hdr[0] = (byte) first;
            if (!readFullyRaw(in, hdr, 1, 2)) {
                log("stdin EOF after hdr read");
                break;
            }
            int plen = hdr[2] & 0xFF;
            byte[] payload = new byte[plen];
            if (plen > 0) {
                if (!readFullyRaw(in, payload, 0, plen)) {
                    log("stdin EOF after payload read; plen=" + plen);
                    break;
                }
            }

            ArrayList<Byte> frame = new ArrayList<>(hdr.length + plen);
            for (byte b : hdr) frame.add(b);
            for (byte b : payload) frame.add(b);
            log("read frame of " + frame.size() + "B");

            HwParcel wReq = new HwParcel();
            HwParcel wReply = new HwParcel();
            wReq.writeInterfaceToken(INFC_V1_0);
            wReq.writeInt8Vector(frame);
            try {
                halBinder.transact(TXN_WRITE, wReq, wReply, 0);
                wReply.verifySuccess();
                int n = wReply.readInt32();
                if (n != frame.size()) log("short write: " + n + "/" + frame.size());
            } catch (Throwable t) {
                log("write failed: " + t);
            }
        }

        // Give in-flight responses time to arrive on callback threads before exit.
        log("draining responses (2s)...");
        try { Thread.sleep(2000); } catch (InterruptedException ignored) {}
    }

    private static int halPrediscover() {
        HwParcel req = new HwParcel();
        HwParcel reply = new HwParcel();
        req.writeInterfaceToken(INFC_V1_0);
        try {
            halBinder.transact(TXN_PREDISCOVER, req, reply, 0);
            reply.verifySuccess();
            return reply.readInt32();
        } catch (Throwable t) {
            log("prediscover() threw: " + t);
            return -1;
        }
    }

    private static void halWrite(byte[] data) {
        ArrayList<Byte> frame = new ArrayList<>(data.length);
        for (byte b : data) frame.add(b);
        HwParcel wReq = new HwParcel();
        HwParcel wReply = new HwParcel();
        wReq.writeInterfaceToken(INFC_V1_0);
        wReq.writeInt8Vector(frame);
        try {
            halBinder.transact(TXN_WRITE, wReq, wReply, 0);
            wReply.verifySuccess();
        } catch (Throwable t) {
            log("halWrite failed: " + t);
        }
    }

    private static void emitData(byte[] buf) {
        synchronized (outLock) {
            try {
                out.write('D');
                out.write(buf);
                out.flush();
            } catch (IOException e) { log("emitData: " + e); }
        }
    }

    private static void emitEvent(int ev, int st) {
        synchronized (outLock) {
            try {
                out.write('E');
                out.write(ev & 0xFF);
                out.write(st & 0xFF);
                out.flush();
            } catch (IOException e) { log("emitEvent: " + e); }
        }
    }

    private static boolean readFullyRaw(java.io.InputStream in, byte[] buf, int off, int len) {
        int total = 0;
        while (total < len) {
            try {
                int r = in.read(buf, off + total, len - total);
                if (r < 0) return false;
                total += r;
            } catch (IOException e) {
                return false;
            }
        }
        return true;
    }

    private static void log(String s) {
        err.println(s);
        err.flush();
        synchronized (outLock) {
            try {
                out.write('L');
                for (int i = 0; i < s.length(); i++) {
                    char c = s.charAt(i);
                    if (c >= 0x20 && c < 0x7F) out.write(c);
                    else out.write('?');
                }
                out.write('\n');
                out.flush();
            } catch (IOException ignored) {}
        }
    }
}
