package com.nfcdumper;

/**
 * Résultat de l'attaque dictionnaire + lecture pour un secteur MIFARE Classic.
 */
public final class SectorResult {

    public final int index;
    /** Clé A trouvée (6 octets) ou null si aucune clé du dictionnaire n'a marché. */
    public final byte[] keyA;
    /** Clé B trouvée (6 octets) ou null. */
    public final byte[] keyB;
    /** Blocs déchiffrés du secteur (16 octets chacun) ; une entrée est null si le bloc n'a pu être lu. */
    public final byte[][] blocks;
    public final int firstBlock;

    public SectorResult(int index, int firstBlock, byte[] keyA, byte[] keyB, byte[][] blocks) {
        this.index = index;
        this.firstBlock = firstBlock;
        this.keyA = keyA;
        this.keyB = keyB;
        this.blocks = blocks;
    }

    public boolean hasAnyKey() {
        return keyA != null || keyB != null;
    }

    public int readableBlocks() {
        int n = 0;
        if (blocks != null) for (byte[] b : blocks) if (b != null) n++;
        return n;
    }
}
