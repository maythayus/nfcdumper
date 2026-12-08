package com.nfcdumper;

import java.util.List;
import java.util.Locale;

/**
 * Résultat complet d'un dump MIFARE Classic : UID, SAK, et un {@link SectorResult} par secteur.
 * Fournit l'export au format binaire (compatible Proxmark `hf-mf-*-dump.bin`) et texte.
 */
public final class DumpResult {

    public static final int BLOCK_SIZE = 16;

    public final byte[] uid;
    public final short sak;
    public final List<SectorResult> sectors;

    public DumpResult(byte[] uid, short sak, List<SectorResult> sectors) {
        this.uid = uid;
        this.sak = sak;
        this.sectors = sectors;
    }

    public int totalBlocks() {
        int n = 0;
        for (SectorResult s : sectors) n += s.blocks.length;
        return n;
    }

    public int keysFound() {
        int n = 0;
        for (SectorResult s : sectors) {
            if (s.keyA != null) n++;
            if (s.keyB != null) n++;
        }
        return n;
    }

    public int sectorsFullyKeyed() {
        int n = 0;
        for (SectorResult s : sectors) if (s.keyA != null && s.keyB != null) n++;
        return n;
    }

    public int readableBlocks() {
        int n = 0;
        for (SectorResult s : sectors) n += s.readableBlocks();
        return n;
    }

    /**
     * Dump binaire : blocs lus tels quels ; pour chaque bloc trailer, les clés trouvées sont
     * insérées (6 octets keyA + 3 octets access inchangés si lus + 1 GPB + 6 octets keyB),
     * {@code FF} pour une clé inconnue. Un bloc non lu est rempli de {@code 00}.
     */
    public byte[] toBin() {
        byte[] out = new byte[totalBlocks() * BLOCK_SIZE];
        int off = 0;
        for (SectorResult s : sectors) {
            for (int b = 0; b < s.blocks.length; b++) {
                byte[] blk = s.blocks[b];
                boolean trailer = (b == s.blocks.length - 1);
                if (blk != null) {
                    System.arraycopy(blk, 0, out, off, BLOCK_SIZE);
                }
                if (trailer) {
                    // keyA (0..5)
                    fill(out, off, s.keyA);
                    // keyB (10..15)
                    fill(out, off + 10, s.keyB);
                }
                off += BLOCK_SIZE;
            }
        }
        return out;
    }

    private static void fill(byte[] out, int pos, byte[] key) {
        if (key != null) {
            System.arraycopy(key, 0, out, pos, 6);
        } else {
            for (int i = 0; i < 6; i++) out[pos + i] = (byte) 0xFF;
        }
    }

    /** Résumé texte lisible, secteur par secteur. */
    public String toText() {
        StringBuilder sb = new StringBuilder();
        sb.append("UID : ").append(KeyDictionary.toHex(uid))
          .append("   SAK : ").append(String.format(Locale.US, "%02X", sak)).append('\n');
        sb.append(String.format(Locale.US, "Secteurs: %d  |  clés: %d/%d  |  blocs lus: %d/%d%n%n",
                sectors.size(), keysFound(), sectors.size() * 2, readableBlocks(), totalBlocks()));
        for (SectorResult s : sectors) {
            sb.append(String.format(Locale.US, "── Secteur %d ──  A=%s  B=%s%n",
                    s.index,
                    s.keyA != null ? KeyDictionary.toHex(s.keyA) : "???",
                    s.keyB != null ? KeyDictionary.toHex(s.keyB) : "???"));
            for (int b = 0; b < s.blocks.length; b++) {
                int absBlk = s.firstBlock + b;
                byte[] blk = s.blocks[b];
                if (blk != null) {
                    sb.append(String.format(Locale.US, "   blk%3d : %s%n", absBlk, KeyDictionary.toHex(blk)));
                } else {
                    sb.append(String.format(Locale.US, "   blk%3d : — (non lu : clé absente du dictionnaire → Proxmark requis)%n", absBlk));
                }
            }
        }
        return sb.toString();
    }
}
