package com.nfcdumper;

/**
 * Crypto-1 stream cipher — faithful port of the Proxmark3 "crapto1" reference
 * (crypto1.c / crapto1.h, Garcia et al.). The 48-bit LFSR is stored
 * de-interleaved into two 24-bit halves (odd / even); each clock advances one
 * half through the nonlinear filter {@code f}, folds the feedback taps into the
 * other half, then swaps — matching the published feedback-tap constants.
 *
 * <p>This is the cipher primitive only. It does <b>not</b> recover keys: a valid
 * sector key must already be known (from a dictionary, or a nested / darkside
 * attack) before any of this can decrypt traffic.
 *
 * <p>Verified against the crapto1 reference via a known-answer test
 * (see {@code src/test/java/com/nfcdumper/Crypto1Test.java}).
 */
public final class Crypto1 {

    /** Feedback-tap polynomial over the odd LFSR half. */
    private static final int LF_POLY_ODD = 0x29CE5C;
    /** Feedback-tap polynomial over the even LFSR half. */
    private static final int LF_POLY_EVEN = 0x870804;
    private static final int MASK24 = 0xFFFFFF;

    private int odd;   // 24 significant bits
    private int even;  // 24 significant bits

    private static int bit(long x, int n)   { return (int) ((x >>> n) & 1); }
    private static int beBit(long x, int n)  { return bit(x, n ^ 24); }       // MIFARE big-endian bit order
    private static int parity(int x)         { return Integer.bitCount(x) & 1; }

    /** 20-input nonlinear filter f: five nibble lookups collapsed to one keystream bit. */
    private static int filter(int x) {
        int f;
        f  = (0xf22c0 >>> (x         & 0xf)) & 16;
        f |= (0x6c9c0 >>> ((x >>> 4)  & 0xf)) & 8;
        f |= (0x3c8b0 >>> ((x >>> 8)  & 0xf)) & 4;
        f |= (0x1b270 >>> ((x >>> 12) & 0xf)) & 2;
        f |= (0x0d938 >>> ((x >>> 16) & 0xf)) & 1;
        return (0xEC57E80A >>> f) & 1;
    }

    /**
     * Load a 48-bit sector key into the LFSR.
     *
     * @param key48 the 6-byte key as a long, most-significant byte first
     *              (e.g. {@code 0xFFFFFFFFFFFFL} for the default key)
     */
    public Crypto1(long key48) {
        odd = 0;
        even = 0;
        for (int i = 47; i > 0; i -= 2) {
            odd  = (odd  << 1) | bit(key48, (i - 1) ^ 7);
            even = (even << 1) | bit(key48,  i      ^ 7);
        }
    }

    /** Current odd half of the de-interleaved LFSR state (low 24 bits), for debugging/tests. */
    public int getOdd()  { return odd & MASK24; }
    /** Current even half of the de-interleaved LFSR state (low 24 bits), for debugging/tests. */
    public int getEven() { return even & MASK24; }

    /**
     * Clock the cipher by one bit.
     *
     * @param in        one input bit folded into the feedback (0 while generating pure keystream)
     * @param encrypted {@code true} once the session is authenticated, so the fed-back bit
     *                  is the ciphertext bit
     * @return the keystream bit produced for this clock (0 or 1)
     */
    public int clockBit(int in, boolean encrypted) {
        int ks = filter(odd);

        int feed = ks & (encrypted ? 1 : 0);
        feed ^= (in & 1);
        feed ^= LF_POLY_ODD  & odd;
        feed ^= LF_POLY_EVEN & even;

        even = ((even << 1) | parity(feed)) & MASK24;

        int t = odd;           // swap halves
        odd = even;
        even = t;
        return ks;
    }

    /** Clock eight bits, LSB first, folding in {@code in}. Returns 8 keystream bits. */
    public int clockByte(int in, boolean encrypted) {
        int ret = 0;
        for (int i = 0; i < 8; i++) {
            ret |= clockBit((in >>> i) & 1, encrypted) << i;
        }
        return ret & 0xFF;
    }

    /** Clock 32 bits in MIFARE's big-endian bit order, folding in {@code in}. Returns 32 keystream bits. */
    public int clockWord(int in, boolean encrypted) {
        int ret = 0;
        for (int i = 0; i < 32; i++) {
            ret |= clockBit(beBit(in & 0xFFFFFFFFL, i), encrypted) << (24 ^ i);
        }
        return ret;
    }

    /** Feed 32 bits into the LFSR in BEBIT order without returning keystream (used for UID^nT). */
    public void feed(int data) {
        for (int i = 0; i < 32; i++) {
            clockBit(beBit(data & 0xFFFFFFFFL, i), false);
        }
    }

    /** Encrypted parity: even parity of byte XOR filter peek (no clock), matching C crypto1_parity_bit. */
    public int parityBit(int byteVal) {
        return (Integer.bitCount(byteVal & 0xFF) & 1) ^ filter(odd);
    }

    /** MIFARE Classic PRNG: advance {@code state} by {@code steps} clock cycles. */
    public static int prngSuccessor(int state, int steps) {
        state = Integer.reverseBytes(state);
        for (int i = 0; i < steps; i++) {
            int newBit = ((state >>> 16) ^ (state >>> 18) ^ (state >>> 19) ^ (state >>> 21)) & 1;
            state = (state >>> 1) | (newBit << 31);
        }
        return Integer.reverseBytes(state);
    }
}
