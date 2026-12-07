package com.nfcdumper;

/**
 * Résultat du déchiffrement d'un block.
 */
public class BlockResult {
    private final int blockIndex;
    private final byte[] decryptedData;
    private final boolean isValid;
    
    public BlockResult(int blockIndex, byte[] decryptedData, boolean isValid) {
        this.blockIndex = blockIndex;
        this.decryptedData = decryptedData;
        this.isValid = isValid;
    }
    
    public int getBlockIndex() {
        return blockIndex;
    }
    
    public byte[] getDecryptedData() {
        return decryptedData;
    }
    
    public boolean isValid() {
        return isValid;
    }
    
    /**
     * Convertit les données en chaîne hexadécimale.
     */
    private static String bytesToHex(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }
    
    @Override
    public String toString() {
        return String.format("Block %d: %s (valid=%s)", 
            blockIndex, 
            bytesToHex(decryptedData), 
            isValid);
    }
}
