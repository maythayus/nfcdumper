package com.nfcdumper;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import org.junit.Before;
import org.junit.Test;

/**
 * End-to-end tests for {@link MifareEmulator}: a simulated reader drives the
 * emulator through REQA, anticollision, SEL, the Crypto-1 mutual
 * authentication, and an encrypted READ — all in software, no RF hardware.
 *
 * <p>Cipher sync between the two sides: when the card processes an encrypted
 * word it folds the <em>plaintext</em> into the LFSR feedback
 * ({@code feed = ks ^ cipher ^ poly = plain ^ poly}). The simulated reader
 * therefore clocks the plaintext with {@code encrypted=false}
 * ({@code feed = plain ^ poly}) and XORs the returned keystream to encrypt,
 * keeping both LFSRs identical. See {@link Crypto1Test} for the cipher's
 * known-answer tests.
 */
public class MifareEmulatorTest {

    private static final int ATQA = 0x0004;
    private static final byte SAK  = 0x08;
    private static final long FF_KEY = 0xFFFFFFFFFFFFL;

    private byte[] uid;
    private byte[][] keyA;
    private byte[][] keyB;
    private byte[][] blocks;
    private MifareEmulator emu;

    @Before
    public void setUp() {
        uid = new byte[]{ (byte)0xA4, 0x2F, 0x1B, 0x7C };
        keyA = new byte[16][6];
        keyB = new byte[16][6];
        blocks = new byte[64][16];
        for (int s = 0; s < 16; s++) {
            for (int i = 0; i < 6; i++) { keyA[s][i] = (byte)0xFF; keyB[s][i] = (byte)0xFF; }
        }
        for (int i = 0; i < 16; i++) {
            blocks[1][i] = (byte)(0x10 + i);
            blocks[5][i] = (byte)(0xA0 + i);
        }
        blocks[0][0] = uid[0]; blocks[0][1] = uid[1]; blocks[0][2] = uid[2]; blocks[0][3] = uid[3];
        blocks[0][4] = (byte)(uid[0] ^ uid[1] ^ uid[2] ^ uid[3]);

        emu = new MifareEmulator(uid, ATQA, SAK, keyA, keyB, blocks);
    }

    @Test
    public void anticollisionReturnsAtqaUidSak() {
        byte[] atqa = tx(new byte[]{ 0x26 });               // REQA
        assertEquals(2, atqa.length);
        assertEquals(ATQA & 0xFF, atqa[0] & 0xFF);
        assertEquals((ATQA >> 8) & 0xFF, atqa[1] & 0xFF);

        byte[] uidResp = tx(new byte[]{ (byte)0x93, 0x20 }); // anticollision
        assertEquals(5, uidResp.length);
        assertArrayEquals(uid, new byte[]{ uidResp[0], uidResp[1], uidResp[2], uidResp[3] });
        assertEquals(bcc(), uidResp[4]);

        byte[] sak = tx(sel());                              // SEL
        assertEquals(3, sak.length);
        assertEquals(SAK, sak[0]);
    }

    @Test
    public void authKeyAThenReadReturnsStoredBlock() {
        select(false);
        byte[] block = authAndRead(0x60, 0, 1, keyA[0], 0x00000000);
        assertNotNull("auth+read should succeed with the right key A", block);
        assertArrayEquals(blocks[1], block);
    }

    @Test
    public void authKeyBThenReadReturnsStoredBlock() {
        select(false);
        byte[] block = authAndRead(0x61, 5, 5, keyB[1], 0x00000000);
        assertNotNull("auth+read should succeed with the right key B", block);
        assertArrayEquals(blocks[5], block);
    }

    @Test
    public void wrongKeyIsRejected() {
        select(false);
        byte[] block = authAndRead(0x60, 0, 1, new byte[]{ 0, 0, 0, 0, 0, 0 }, 0x00000000);
        assertNull("auth with a wrong key must be rejected", block);
    }

    @Test
    public void twoSessionsInARowSucceed() {
        select(false);
        assertNotNull(authAndRead(0x60, 0, 1, keyA[0], 0x00000000));
        select(true);  // WUPA wakes the card from the previous session
        assertNotNull(authAndRead(0x61, 5, 5, keyB[1], 0x00000000));
    }

    /**
     * Regression test for the dispatch guard: when the encrypted {nR}{aR} frame
     * begins with {@code 0x60}/{@code 0x61} (the AUTH opcode), the emulator must
     * still treat it as the nonce response. Without the guard it re-enters the
     * AUTH branch, restarts authentication, and returns a fresh nT instead of aT.
     */
    @Test
    public void authSucceedsWhenEncryptedNonceStartsWithAuthOpcode() {
        select(false);
        byte[] nTb = tx(new byte[]{ 0x60, 0 });
        assertEquals(4, nTb.length);
        int nT = beWord(nTb, 0);
        int uid32 = beWord(uid, 0);

        // Find a reader nonce whose ENCRYPTED first byte is an AUTH opcode.
        // Vary nR's high bits — the encrypted MSB is driven by them, so a low
        // counter would never change it.
        int chosenNrEnc = 0;
        Crypto1 rc = null;
        for (int hi = 0; hi < 0x10000; hi++) {
            int nR = hi << 16;
            Crypto1 t = new Crypto1(FF_KEY);
            t.feed(uid32 ^ nT);
            int enc = nR ^ t.clockWord(nR, false);
            int msb = (enc >>> 24) & 0xFF;
            if (msb == 0x60 || msb == 0x61) { chosenNrEnc = enc; rc = t; break; }
        }
        assertNotNull("expected to find a nonce whose ciphertext starts with 0x60/0x61", rc);

        int aR = Crypto1.prngSuccessor(nT, 64);
        int arEnc = aR ^ rc.clockWord(aR, false);
        byte[] nrar = new byte[8];
        putWord(nrar, 0, chosenNrEnc);
        putWord(nrar, 4, arEnc);

        byte[] aTb = tx(nrar);
        assertEquals("opcode-prefixed nonce must still authenticate", 4, aTb.length);
        int aTexp = Crypto1.prngSuccessor(nT, 96);
        assertEquals(aTexp, beWord(aTb, 0) ^ rc.clockWord(aTexp, false));
    }

    // --- reader simulation helpers ---

    private byte[] tx(byte[] cmd) {
        MifareEmulator.Response r = emu.process(cmd, cmd.length);
        int n = Math.abs(r.length);
        byte[] out = new byte[n];
        if (n > 0) System.arraycopy(r.data, 0, out, 0, n);
        return out;
    }

    private byte bcc() {
        return (byte)(uid[0] ^ uid[1] ^ uid[2] ^ uid[3]);
    }

    private byte[] sel() {
        return new byte[]{ (byte)0x93, 0x70, uid[0], uid[1], uid[2], uid[3], bcc() };
    }

    private void select(boolean wupa) {
        tx(new byte[]{ (byte)(wupa ? 0x52 : 0x26) });
        tx(new byte[]{ (byte)0x93, 0x20 });
        tx(sel());
    }

    /** Full Crypto-1 auth + encrypted READ; returns the decrypted 16-byte block, or null on failure. */
    private byte[] authAndRead(int authCmd, int authBlock, int readBlock, byte[] key, int nR) {
        byte[] nTb = tx(new byte[]{ (byte) authCmd, (byte) authBlock });
        if (nTb.length != 4) return null;
        int nT = beWord(nTb, 0);

        long key48 = 0;
        for (int i = 0; i < 6; i++) key48 = (key48 << 8) | (key[i] & 0xFF);

        Crypto1 rc = new Crypto1(key48);
        rc.feed(beWord(uid, 0) ^ nT);

        int nrEnc = nR ^ rc.clockWord(nR, false);
        int aR = Crypto1.prngSuccessor(nT, 64);
        int arEnc = aR ^ rc.clockWord(aR, false);

        byte[] nrar = new byte[8];
        putWord(nrar, 0, nrEnc);
        putWord(nrar, 4, arEnc);
        byte[] aTb = tx(nrar);
        if (aTb.length != 4) return null;               // rejected

        int aTexp = Crypto1.prngSuccessor(nT, 96);
        if ((beWord(aTb, 0) ^ rc.clockWord(aTexp, false)) != aTexp) return null;

        byte[] cmd = { 0x30, (byte) readBlock, 0, 0 };   // READ (CRC ignored by emulator)
        byte[] cmdEnc = new byte[4];
        for (int i = 0; i < 4; i++) {
            int ks = rc.clockByte(cmd[i] & 0xFF, false);
            cmdEnc[i] = (byte)((cmd[i] & 0xFF) ^ ks);
        }
        byte[] respEnc = tx(cmdEnc);
        if (respEnc.length != 18) return null;

        byte[] plain = new byte[16];
        for (int i = 0; i < 16; i++) {
            int ks = rc.clockByte(respEnc[i] & 0xFF, true);
            plain[i] = (byte)((respEnc[i] & 0xFF) ^ ks);
        }
        return plain;
    }

    private static int beWord(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
             | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    private static void putWord(byte[] b, int off, int w) {
        b[off] = (byte)(w >>> 24); b[off + 1] = (byte)(w >>> 16);
        b[off + 2] = (byte)(w >>> 8); b[off + 3] = (byte) w;
    }
}
