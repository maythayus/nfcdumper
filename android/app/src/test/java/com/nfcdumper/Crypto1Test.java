package com.nfcdumper;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

/**
 * Known-answer tests for {@link Crypto1} and {@link SectorCrypto}.
 *
 * The expected values were produced by a faithful port of the Proxmark3
 * "crapto1" reference (crypto1.c / crapto1.h) run against fixed inputs, then
 * cross-checked against this Java implementation. See the project history for
 * the generator.
 */
public class Crypto1Test {

    private static final long KEY = 0xA0A1A2A3A4A5L;

    @Test
    public void keyLoadsIntoExpectedLfsrState() {
        Crypto1 c = new Crypto1(KEY);
        assertEquals(0x33BB33, c.getOdd());
        assertEquals(0x08084C, c.getEven());
    }

    @Test
    public void clockWordMatchesReference() {
        Crypto1 c = new Crypto1(KEY);
        int ks0 = c.clockWord(0x6E1E7AAB, false);
        int ks1 = c.clockWord(0x00000000, false);
        assertEquals(0x1045D8F1, ks0);
        assertEquals(0xB1C8BC91, ks1);
    }

    @Test
    public void clockByteMatchesReference() {
        Crypto1 c = new Crypto1(KEY);
        int[] expected = {0x70, 0xFD, 0xEA, 0x9D};
        for (int exp : expected) {
            assertEquals(exp, c.clockByte(0x00, false));
        }
    }

    @Test
    public void sectorCryptoDecryptsKnownCiphertext() {
        // Session primed with cleartext uid ^ nt, then 16 encrypted bytes read.
        int uid = 0x1234ABCD;
        int nt = 0x6E1E7AAB;
        byte[] cipher = hex("7D1E1336 7C5C0237 4AC82BC9 53172DE0");

        SectorCrypto sc = new SectorCrypto(KEY);
        sc.mixCleartext(uid ^ nt);
        byte[] plain = sc.decrypt(cipher);

        byte[] expected = new byte[16];
        for (int i = 0; i < 16; i++) expected[i] = (byte) i; // 00 01 .. 0F
        assertArrayEquals(expected, plain);
    }

    @Test
    public void sectorCryptoSplitsBlocksAndChecksUidBcc() {
        // One 16-byte block decrypting to a valid manufacturer block:
        // UID = 01 02 03 04, BCC = 01^02^03^04 = 04.
        int uid = 0x1234ABCD;
        int nt = 0x6E1E7AAB;

        // Encrypt a crafted plaintext block with a fresh, identically primed cipher.
        byte[] plainBlock = new byte[]{
                0x01, 0x02, 0x03, 0x04, 0x04,          // UID + BCC
                0x08, 0x04, 0x00, 0x62, 0x63,
                0x64, 0x65, 0x66, 0x67, 0x68, 0x69
        };
        byte[] cipherBlock = encryptWithSession(KEY, uid ^ nt, plainBlock);

        SectorCrypto sc = new SectorCrypto(KEY);
        sc.mixCleartext(uid ^ nt);
        List<BlockResult> blocks = sc.decryptSector(cipherBlock, 0);

        assertEquals(1, blocks.size());
        assertArrayEquals(plainBlock, blocks.get(0).getDecryptedData());
        assertTrue("manufacturer block UID BCC should validate", blocks.get(0).isValid());
    }

    @Test
    public void uidBccDetectsCorruption() {
        byte[] good = {0x01, 0x02, 0x03, 0x04, 0x04};
        byte[] bad = {0x01, 0x02, 0x03, 0x04, 0x05};
        assertTrue(SectorCrypto.uidBccOk(good));
        assertFalse(SectorCrypto.uidBccOk(bad));
    }

    // --- helpers ---

    /**
     * Encrypt plaintext through a session primed exactly like the decryptor,
     * so the test's ciphertext round-trips. Mirrors crypto1 encryption, where
     * each keystream bit is taken before the plaintext bit is fed back.
     */
    private static byte[] encryptWithSession(long key, int cleartextPrime, byte[] plaintext) {
        Crypto1 c = new Crypto1(key);
        c.clockWord(cleartextPrime, false);
        byte[] out = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i++) {
            int pt = plaintext[i] & 0xFF;
            int ks = c.clockByte(pt, false); // feeding plaintext == crypto1 encryption feedback
            out[i] = (byte) (pt ^ ks);
        }
        return out;
    }

    private static byte[] hex(String s) {
        String h = s.replaceAll("\\s", "");
        byte[] out = new byte[h.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
