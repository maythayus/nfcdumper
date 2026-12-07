package com.nfcdumper;

import java.util.Arrays;

/**
 * Utilitaires de test pour le traitement Crypto-1.
 */
public class TestUtilities {
    
    /**
     * Génère des données d'exemple pour tester la génération de flux de clé.
     */
    public static byte[] generateSampleData(int length) {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) {
            data[i] = (byte) (i % 256);
        }
        return data;
    }
    
    /**
     * Génère des bytes aléatoires pour simulation de données brutes NFC.
     */
    public static byte[] generateRandomBytes(int length) {
        byte[] random = new byte[length];
        for (int i = 0; i < length; i++) {
            random[i] = (byte) (Math.random() * 256);
        }
        return random;
    }
    
    /**
     * Affiche les bytes sous forme hexadécimale.
     */
    public static String bytesToHex(byte[] bytes) {
        if (bytes == null) {
            return "null";
        }
        
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02X ", b));
        }
        return result.toString();
    }
    
    /**
     * Affiche les bytes sous forme hexadécimale compacte (sans espaces).
     */
    public static String bytesToHexCompact(byte[] bytes) {
        if (bytes == null) {
            return "null";
        }
        
        StringBuilder result = new StringBuilder();
        for (byte b : bytes) {
            result.append(String.format("%02X", b));
        }
        return result.toString();
    }
    
    /**
     * Simule une séquence de commandes MIFARE Classic pour tester le déchiffrement.
     */
    public static class CommandSequence {
        private final byte[] uid;
        
        public CommandSequence(byte[] uid) {
            this.uid = uid;
        }
        
        public byte[] requestSector() {
            // SFC = 0x60 for request sector
            return new byte[]{(byte) 0x60, (byte) (uid.length + 1), 0x00};
        }
        
        public byte[] authenticateSector() {
            // SFC = 0x08 for authenticate
            return new byte[]{(byte) 0x08, (byte) (uid.length + 1), 0x00};
        }
    }
}
