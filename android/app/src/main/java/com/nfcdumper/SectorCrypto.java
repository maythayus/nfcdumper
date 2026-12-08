package com.nfcdumper;

import java.util.ArrayList;
import java.util.List;

/**
 * Decrypts the data phase of an authenticated MIFARE Classic session using the
 * real {@link Crypto1} cipher.
 *
 * <p>Usage mirrors the card protocol:
 * <ol>
 *   <li>Construct with the 6-byte sector key.</li>
 *   <li>Drive the authentication handshake with {@link #mixCleartext} /
 *       {@link #mixEncrypted} so the cipher reaches the data-phase stream
 *       position. The first, unambiguous step is {@code mixCleartext(uid ^ nt)}.</li>
 *   <li>Feed the encrypted bytes captured from the card into {@link #decryptSector}
 *       (or {@link #decrypt}).</li>
 * </ol>
 *
 * <p>Geometry is real MIFARE Classic: a block is 16 bytes and a 1K sector is
 * 4 blocks. There is no per-data-block integrity field in MIFARE, so block
 * validity is only meaningful for the manufacturer block (sector 0, block 0),
 * whose 5th byte is the UID BCC. {@link BlockResult#isValid()} reflects that
 * check for the manufacturer block and is reported {@code true} ("decrypted,
 * nothing to verify") for every other block.
 */
public final class SectorCrypto {

    public static final int BLOCK_SIZE = 16;        // bytes per MIFARE block
    public static final int BLOCKS_PER_SECTOR = 4;  // MIFARE Classic 1K sector

    private final Crypto1 cipher;

    /** Start a Crypto-1 session for the given sector key. */
    public SectorCrypto(long key48) {
        this.cipher = new Crypto1(key48);
    }

    /** Convenience: key as a 6-byte array, most-significant byte first. */
    public SectorCrypto(byte[] key6) {
        this(keyToLong(key6));
    }

    private static long keyToLong(byte[] key6) {
        if (key6 == null || key6.length != 6) {
            throw new IllegalArgumentException("MIFARE key must be exactly 6 bytes");
        }
        long k = 0;
        for (byte b : key6) {
            k = (k << 8) | (b & 0xFF);
        }
        return k;
    }

    /** Fold a 32-bit cleartext word into the cipher (e.g. {@code uid ^ nt}). */
    public void mixCleartext(int word) {
        cipher.clockWord(word, false);
    }

    /** Fold a 32-bit encrypted word into the cipher (e.g. the reader nonce {@code nr}). */
    public void mixEncrypted(int word) {
        cipher.clockWord(word, true);
    }

    /**
     * Decrypt a run of encrypted bytes read from the card during the
     * authenticated session, advancing the cipher stream.
     */
    public byte[] decrypt(byte[] encrypted) {
        if (encrypted == null) {
            throw new IllegalArgumentException("encrypted must not be null");
        }
        byte[] out = new byte[encrypted.length];
        for (int i = 0; i < encrypted.length; i++) {
            int ct = encrypted[i] & 0xFF;
            int ks = cipher.clockByte(ct, true);
            out[i] = (byte) (ct ^ ks);
        }
        return out;
    }

    /**
     * Decrypt one or more whole 16-byte blocks and return them individually.
     *
     * @param encryptedSector encrypted data, a whole number of 16-byte blocks
     * @param firstBlockIndex absolute index of the first block (used only to
     *                        decide whether the UID-BCC check applies)
     */
    public List<BlockResult> decryptSector(byte[] encryptedSector, int firstBlockIndex) {
        if (encryptedSector == null || encryptedSector.length == 0
                || encryptedSector.length % BLOCK_SIZE != 0) {
            throw new IllegalArgumentException(
                    "encryptedSector length must be a positive multiple of " + BLOCK_SIZE);
        }

        List<BlockResult> results = new ArrayList<>();
        byte[] plain = decrypt(encryptedSector);

        int blockCount = plain.length / BLOCK_SIZE;
        for (int b = 0; b < blockCount; b++) {
            int off = b * BLOCK_SIZE;
            byte[] block = new byte[BLOCK_SIZE];
            System.arraycopy(plain, off, block, 0, BLOCK_SIZE);

            int absIndex = firstBlockIndex + b;
            boolean valid = (absIndex == 0) ? uidBccOk(block) : true;
            results.add(new BlockResult(absIndex, block, valid));
        }
        return results;
    }

    /**
     * MIFARE manufacturer-block UID BCC: byte 4 must equal the XOR of UID
     * bytes 0..3 (valid for a 4-byte UID card).
     */
    public static boolean uidBccOk(byte[] manufacturerBlock) {
        if (manufacturerBlock == null || manufacturerBlock.length < 5) {
            return false;
        }
        int bcc = 0;
        for (int i = 0; i < 4; i++) {
            bcc ^= manufacturerBlock[i] & 0xFF;
        }
        return (bcc & 0xFF) == (manufacturerBlock[4] & 0xFF);
    }
}
