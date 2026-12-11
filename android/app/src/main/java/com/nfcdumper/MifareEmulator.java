package com.nfcdumper;

/**
 * MIFARE Classic 1K card emulation state machine.
 * Java port of firmware/mifare.c — processes raw ISO 14443-3A commands
 * and returns responses, handling the full Crypto-1 authentication flow.
 *
 * <p>Important: Java {@link Crypto1#clockBit} returns keystream only,
 * whereas the C {@code crypto1_bit} returns {@code ks ^ input}. All
 * encrypt/decrypt in this class uses explicit XOR.
 */
public final class MifareEmulator {

    private static final int ST_IDLE      = 0;
    private static final int ST_READY     = 1;
    private static final int ST_ACTIVE    = 2;
    private static final int ST_AUTH_WAIT = 3;
    private static final int ST_AUTHED    = 4;
    private static final int ST_HALT      = 5;

    private static final int CMD_REQA    = 0x26;
    private static final int CMD_WUPA    = 0x52;
    private static final int CMD_SEL1    = 0x93;
    private static final int CMD_AUTH_A  = 0x60;
    private static final int CMD_AUTH_B  = 0x61;
    private static final int CMD_READ    = 0x30;
    private static final int CMD_WRITE   = 0xA0;
    private static final int CMD_HALT    = 0x50;

    private static final int NUM_SECTORS     = 16;
    private static final int BLOCKS_PER_SEC  = 4;
    private static final int TOTAL_BLOCKS    = 64;
    private static final int BLOCK_SIZE      = 16;

    private final byte[] uid;
    private final int atqa;
    private final byte sak;
    private final byte uidBcc;
    private final byte[][] blocks;
    private final byte[][] keyA;
    private final byte[][] keyB;

    private int state;
    private boolean authed;
    private int authedSector;
    private Crypto1 crypto;
    private int prngState;
    private int nT;

    public byte[] getUid() { return uid.clone(); }
    public int getAtqa() { return atqa; }
    public byte getSak() { return sak; }

    public MifareEmulator(byte[] uid, int atqa, byte sak, byte[][] keyA, byte[][] keyB, byte[][] blocks) {
        this.uid = uid.clone();
        this.atqa = atqa;
        this.sak = sak;
        this.uidBcc = (byte)(uid[0] ^ uid[1] ^ uid[2] ^ uid[3]);
        this.keyA = keyA;
        this.keyB = keyB;
        this.blocks = blocks;
        this.state = ST_IDLE;
        this.authed = false;
        this.authedSector = 0;
        this.prngState = 0x01020304;
        this.nT = 0;
    }

    public static class Response {
        public final byte[] data;
        public final byte[] parity;
        public final int length;

        public Response(byte[] data, byte[] parity, int length) {
            this.data = data;
            this.parity = parity;
            this.length = length;
        }
    }

    /** Reset to idle. */
    public void reset() {
        state = ST_IDLE;
        authed = false;
        crypto = null;
    }

    /**
     * Process one reader command.
     * @return Response with length > 0 for normal, negative for short frame, 0 for no response.
     */
    public Response process(byte[] cmdIn, int cmdLen) {
        byte[] resp = new byte[20];
        byte[] respParity = new byte[20];
        byte[] cmd = new byte[Math.min(cmdLen, 32)];
        System.arraycopy(cmdIn, 0, cmd, 0, cmd.length);
        cmdLen = cmd.length;

        if (cmdLen == 1 && ((cmd[0] & 0xFF) == CMD_REQA || (cmd[0] & 0xFF) == CMD_WUPA)) {
            if ((cmd[0] & 0xFF) == CMD_WUPA || state == ST_IDLE) {
                state = ST_READY;
                authed = false;
                resp[0] = (byte)(atqa & 0xFF);
                resp[1] = (byte)((atqa >> 8) & 0xFF);
                return new Response(resp, respParity, -2);
            }
            return new Response(resp, respParity, 0);
        }

        // While awaiting the encrypted {nR}{aR} response (8 bytes), never re-dispatch
        // by opcode: the ciphertext's first byte can equal REQA/SEL/AUTH and would
        // otherwise misroute the nonce, failing ~3% of real authentications.
        if (cmdLen >= 2 && (cmd[0] & 0xFF) == CMD_SEL1 && state != ST_AUTH_WAIT) {
            if ((cmd[1] & 0xFF) == 0x20 && cmdLen == 2) {
                resp[0] = uid[0]; resp[1] = uid[1];
                resp[2] = uid[2]; resp[3] = uid[3];
                resp[4] = uidBcc;
                return new Response(resp, respParity, 5);
            }
            if ((cmd[1] & 0xFF) == 0x70 && cmdLen >= 7) {
                if (cmd[2] == uid[0] && cmd[3] == uid[1] &&
                    cmd[4] == uid[2] && cmd[5] == uid[3]) {
                    state = ST_ACTIVE;
                    resp[0] = sak;
                    int crc = crcA(resp, 0, 1);
                    resp[1] = (byte)(crc & 0xFF);
                    resp[2] = (byte)((crc >> 8) & 0xFF);
                    return new Response(resp, respParity, 3);
                }
                return new Response(resp, respParity, 0);
            }
        }

        if (cmdLen >= 2 && ((cmd[0] & 0xFF) == CMD_AUTH_A || (cmd[0] & 0xFF) == CMD_AUTH_B)
                && state != ST_AUTH_WAIT) {
            int block = cmd[1] & 0xFF;
            int sector = block / BLOCKS_PER_SEC;
            if (sector >= NUM_SECTORS)
                return new Response(resp, respParity, 0);

            byte[] key = ((cmd[0] & 0xFF) == CMD_AUTH_A) ? keyA[sector] : keyB[sector];
            long key48 = 0;
            for (int i = 0; i < 6; i++)
                key48 = (key48 << 8) | (key[i] & 0xFF);

            nT = prngState;
            prngState = Crypto1.prngSuccessor(prngState, 32);

            crypto = new Crypto1(key48);

            int uid32 = ((uid[0] & 0xFF) << 24) | ((uid[1] & 0xFF) << 16)
                      | ((uid[2] & 0xFF) << 8)  | (uid[3] & 0xFF);
            crypto.feed(uid32 ^ nT);

            resp[0] = (byte)((nT >> 24) & 0xFF);
            resp[1] = (byte)((nT >> 16) & 0xFF);
            resp[2] = (byte)((nT >> 8) & 0xFF);
            resp[3] = (byte)(nT & 0xFF);

            authedSector = sector;
            state = ST_AUTH_WAIT;
            authed = false;
            return new Response(resp, respParity, 4);
        }

        if (state == ST_AUTH_WAIT && cmdLen >= 8) {
            int nrEnc = ((cmd[0] & 0xFF) << 24) | ((cmd[1] & 0xFF) << 16)
                      | ((cmd[2] & 0xFF) << 8)  | (cmd[3] & 0xFF);
            int arEnc = ((cmd[4] & 0xFF) << 24) | ((cmd[5] & 0xFF) << 16)
                      | ((cmd[6] & 0xFF) << 8)  | (cmd[7] & 0xFF);

            crypto.clockWord(nrEnc, true);
            int ksAr = crypto.clockWord(arEnc, true);
            int aR = arEnc ^ ksAr;

            int expectedAR = Crypto1.prngSuccessor(nT, 64);
            if (aR != expectedAR) {
                state = ST_IDLE;
                authed = false;
                return new Response(resp, respParity, 0);
            }

            int aT = Crypto1.prngSuccessor(nT, 96);
            int ksAt = crypto.clockWord(aT, false);
            int aTEnc = aT ^ ksAt;

            resp[0] = (byte)((aTEnc >> 24) & 0xFF);
            resp[1] = (byte)((aTEnc >> 16) & 0xFF);
            resp[2] = (byte)((aTEnc >> 8) & 0xFF);
            resp[3] = (byte)(aTEnc & 0xFF);

            state = ST_AUTHED;
            authed = true;
            return new Response(resp, respParity, 4);
        }

        if (authed && state == ST_AUTHED) {
            decryptCommand(cmd, cmdLen);

            if ((cmd[0] & 0xFF) == CMD_READ && cmdLen >= 4) {
                int block = cmd[1] & 0xFF;
                if (block >= TOTAL_BLOCKS) {
                    resp[0] = 0x00;
                    encryptResponse(resp, respParity, 1);
                    return new Response(resp, respParity, 1);
                }
                System.arraycopy(blocks[block], 0, resp, 0, BLOCK_SIZE);
                int crc = crcA(resp, 0, BLOCK_SIZE);
                resp[16] = (byte)(crc & 0xFF);
                resp[17] = (byte)((crc >> 8) & 0xFF);
                encryptResponse(resp, respParity, 18);
                return new Response(resp, respParity, 18);
            }

            if ((cmd[0] & 0xFF) == CMD_WRITE && cmdLen >= 4) {
                int block = cmd[1] & 0xFF;
                if (block >= TOTAL_BLOCKS) {
                    resp[0] = 0x00;
                    encryptResponse(resp, respParity, 1);
                    return new Response(resp, respParity, 1);
                }
                resp[0] = 0x0A;
                encryptResponse(resp, respParity, 1);
                return new Response(resp, respParity, -1);
            }

            if ((cmd[0] & 0xFF) == CMD_HALT && cmdLen >= 4) {
                state = ST_HALT;
                authed = false;
                return new Response(resp, respParity, 0);
            }
        }

        return new Response(resp, respParity, 0);
    }

    private void encryptResponse(byte[] resp, byte[] parity, int len) {
        for (int i = 0; i < len; i++) {
            parity[i] = (byte) crypto.parityBit(resp[i] & 0xFF);
            int ks = crypto.clockByte(resp[i] & 0xFF, false);
            resp[i] = (byte)((resp[i] & 0xFF) ^ ks);
        }
    }

    private void decryptCommand(byte[] cmd, int len) {
        for (int i = 0; i < len; i++) {
            int ks = crypto.clockByte(cmd[i] & 0xFF, true);
            cmd[i] = (byte)((cmd[i] & 0xFF) ^ ks);
        }
    }

    private static int crcA(byte[] data, int off, int len) {
        int crc = 0x6363;
        for (int i = off; i < off + len; i++) {
            int ch = (data[i] & 0xFF) ^ (crc & 0xFF);
            ch ^= (ch << 4) & 0xFF;
            crc = ((crc >> 8) & 0xFF)
                ^ ((ch << 8) & 0xFFFF)
                ^ ((ch << 3) & 0xFFFF)
                ^ ((ch >> 4) & 0xFFFF);
        }
        return crc & 0xFFFF;
    }
}
