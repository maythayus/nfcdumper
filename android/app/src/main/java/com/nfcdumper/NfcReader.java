package com.nfcdumper;

import java.security.SecureRandom;

/**
 * Génère des données de tag simulées pour tester l'UI et l'export sans tag physique.
 *
 * Note : les données produites n'ont pas à être conformes à la structure réelle d'un
 * MIFARE Classic/Ultralight, elles servent uniquement à alimenter l'affichage.
 */
public class NfcReader {

    private static final SecureRandom random = new SecureRandom();

    /**
     * Génère un tag MIFARE Classic 1K simulé (UID 7 octets, block 0 + 8 "secteurs").
     */
    public static SimulatedTagData generateSimulatedClassicTag() {
        byte[] uid = new byte[7];
        random.nextBytes(uid);

        // Block 0 : bloc fabricant simulé (valeurs arbitraires, non conformes à un vrai tag)
        byte[] block0 = new byte[16];
        random.nextBytes(block0);
        System.arraycopy(uid, 0, block0, 0, Math.min(uid.length, block0.length));

        // 8 blocs de données aléatoires de 16 octets
        byte[][] sectors = new byte[8][16];
        for (int i = 0; i < sectors.length; i++) {
            random.nextBytes(sectors[i]);
        }

        return new SimulatedTagData(uid, block0, sectors);
    }

    /**
     * Génère un tag MIFARE Ultralight simulé (UID 4 octets, 16 pages de 16 octets).
     */
    public static SimulatedTagData generateSimulatedUltralightTag() {
        byte[] uid = new byte[4];
        random.nextBytes(uid);

        byte[][] pages = new byte[16][16];
        for (int i = 0; i < pages.length; i++) {
            random.nextBytes(pages[i]);
        }

        return new SimulatedTagData(uid, null, pages);
    }

    /**
     * Données de tag simulées (UID + block 0 optionnel + blocs/pages de données).
     */
    public static class SimulatedTagData {
        private final byte[] uid;
        private final byte[] block0;
        private final byte[][] data; // secteurs (Classic) ou pages (Ultralight)

        public SimulatedTagData(byte[] uid, byte[] block0, byte[][] data) {
            this.uid = uid;
            this.block0 = block0;
            this.data = data;
        }

        public byte[] getUid() { return uid; }
        public byte[] getBlock0() { return block0; }
        public byte[][] getData() { return data; }
    }
}
