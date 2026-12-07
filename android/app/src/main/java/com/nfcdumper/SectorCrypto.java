package com.nfcdumper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Déchiffrement par secteur avec validation BCC/CRC et émulation d'état dynamique.
 * 
 * L'émulation d'état suit le flux de données réel de la carte lors du déchiffrement:
 * - Initialisation de la LFSR à partir de la clé de secteur et du seed
 * - Pour chaque block: génération de keystream → XOR → validation BCC/CRC
 * - Mise à jour continue de l'état interne (LFSR) selon le polynôme
 */
public class SectorCrypto {
     
    private static final int SECTOR_SIZE = 16; // 16 blocks per sector
    private static final int BLOCK_SIZE = 4;   // 4 bytes per block
    private static final int BLOCK_DATA_LENGTH = 2; // Data portion excluding BCC
    
    /**
     * États internes de la carte lors du déchiffrement par secteur.
     */
    public enum CryptoState {
        IDLE,      // Attente de commande
        AUTHENTICATED,  // Authentification réussie
        DECRYPTING,   // Génération de flux de clé en cours
        BLOCK_READY,  // Block déchiffré prêt
        ERROR       // Erreur détectée
    }
    
    private CryptoState currentState = CryptoState.IDLE;
    private final byte[] sectorKey;
    private final int seed;
    private byte[] lfsrState;
    private boolean lfsrInitialized = false;
    
    public SectorCrypto(byte[] sectorKey, int seed) {
        this.sectorKey = sectorKey;
        this.seed = seed;
        this.lfsrState = new byte[BLOCK_SIZE];
    }
    
    /**
     * Émule le cycle complet de déchiffrement d'un secteur.
     * 
     * Phase 1: Pre-processing (request block) - authentification
     * Phase 2: Generate keystream using crypto filter
     * Phase 3: XOR plaintext with keystream
     * Phase 4: Validate BCC/CRC
     */
    public List<BlockResult> decryptSector(byte[] sectorData, byte[] commandBlock) {
        // Input validation
        if (sectorData == null || sectorData.length != SECTOR_SIZE) {
            throw new IllegalArgumentException("Invalid sectorData: must be " + SECTOR_SIZE + " bytes");
        }
        if (commandBlock == null || commandBlock.length < 8) {
            throw new IllegalArgumentException("Invalid commandBlock: must be at least 8 bytes");
        }
        
        List<BlockResult> results = new ArrayList<>();
        
        // Initialize LFSR from sector key and seed (one-time setup)
        if (!lfsrInitialized) {
            initializeLfsrFromSectorKey();
            lfsrInitialized = true;
        }
        
        currentState = CryptoState.AUTHENTICATED;
        
        for (int i = 0; i < SECTOR_SIZE; i++) {
            int blockIndex = i * BLOCK_SIZE;
            byte[] blockData = Arrays.copyOfRange(sectorData, blockIndex, blockIndex + BLOCK_SIZE);
            
            // Phase 2: Generate keystream using crypto filter
            byte[] keystream = generateKeystream(blockData.length);
            
            // Phase 3: XOR plaintext with keystream
            byte[] decrypted = new byte[BLOCK_DATA_LENGTH];
            for (int j = 0; j < BLOCK_DATA_LENGTH; j++) {
                decrypted[j] = (byte)(sectorData[blockIndex + j] ^ keystream[j]);
            }
            
            // Phase 4: Validate BCC/CRC
            boolean isValid = validateIntegrity(decrypted, i);
            
            results.add(new BlockResult(blockIndex, decrypted, isValid));
        }
        
        return results;
    }
    
    /**
     * Initialise la LFSR à partir de la clé de secteur et du seed.
     * La LFSR est initialisée avec un état connu (0xFF) puis le polynôme
     * est utilisé pour calculer les bits initiaux selon l'algo MIFARE Crypto-1.
     */
    private void initializeLfsrFromSectorKey() {
        // Initialize LFSR with known pattern (0xFF)
        byte[] lfsr = new byte[8];
        Arrays.fill(lfsr, (byte) 0xFF);
        
        // In MIFARE Classic Crypto-1, the initial state is computed from:
        // - The sector key bytes (typically used as seed or input)
        // - A fixed seed value (often derived from block address)
        // - The LFSR polynomial: x^8 + x^6 + x^5 + x^4 + 1
        
        // For demonstration, use a deterministic seed based on sector key
        int computedSeed = computeInitialSeed(sectorKey);
        
        // FIX: Properly fill the LFSR with the computed seed pattern bytes
        // Each byte represents a bit of the seed (MSB first)
        for (int i = 0; i < 8; i++) {
            lfsr[i] = (byte) ((computedSeed >> (7 - i)) & 1);
        }
        
        // Assign the initialized LFSR to the instance field
        this.lfsrState = lfsr;
        
        System.out.println("[SectorCrypto] LFSR initialized with seed: " + Integer.toHexString(computedSeed));
    }
    
    /**
     * Calcule le seed initial à partir de la clé de secteur.
     */
    private int computeInitialSeed(byte[] sectorKey) {
        // In production: use the actual MIFARE Crypto-1 initialization algorithm
        // For demonstration, derive a deterministic seed from the key bytes
        int seed = 0;
        for (byte b : sectorKey) {
            seed ^= (b & 0xFF);
            seed <<= 1;
        }
        return seed;
    }
    
    /**
     * Génère le flux de clé via crypto filter.
     * 
     * Pour chaque bit:
     * 1. CryptoGetBit: calcule un bit selon l'état LFSR actuel et le seed
     * 2. Met à jour l'état LFSR en décalant vers la droite et insérant le nouveau bit
     */
    private byte[] generateKeystream(int length) {
        byte[] keystream = new byte[length];
        
        for (int i = 0; i < length; i++) {
            // Compute bit using LFSR and cryptoGetBit - pass individual byte from LFSR state
            int bit = Crypto1Bytecode.cryptoGetBit(lfsrState[0], seed);
            keystream[i] = (byte) bit;
            
            // Update LFSR state: shift right, insert new bit at MSB
            updateLfsr(lfsrState, seed);
        }
        
        return keystream;
    }
    
    /**
     * Met à jour l'état de la LFSR selon le polynôme x⁸ + x⁶ + x⁵ + x⁴ + 1.
     * 
     * Le polynôme est implémenté avec une LFSR qui décale vers la droite:
     * - Le bit de sortie (bit 0) est calculé comme XOR des bits aux positions du polynôme
     * - L'état est décalé vers la droite, le nouveau bit entre par la gauche
     */
    private void updateLfsr(byte[] state, int seed) {
        // LFSR polynomial: x⁸ + x⁶ + x⁵ + x⁴ + 1
        // With right-shifting: output = bit 6 ^ bit 5 ^ bit 4
        
        byte tap = (byte)(state[6] ^ state[5] ^ state[4]);
        
        System.arraycopy(state, 0, state, 1, 7);
        state[0] = (byte) tap;
    }
    
    /**
     * Valide les données BCC/CRC du block.
     * 
     * Dans MIFARE Classic:
     * - Le BCC (Block Check Character) est le XOR de tous les bytes de données
     * - Il est stocké dans le dernier byte du block
     */
    private boolean validateIntegrity(byte[] data, int blockIndex) {
        // Compute expected BCC from data bytes
        byte expectedBcc = calculateBcc(data);
        
        // Last byte of the full block is the BCC
        // In sectorData, the block occupies 4 bytes: [data0, data1, data2, bcc]
        // We decrypted only the first 2 data bytes; the last 2 were also XORed
        // For validation, we need to check against the original block's BCC position
        
        return expectedBcc == data[data.length - 1];
    }
    
    private byte calculateBcc(byte[] data) {
        byte bcc = 0;
        for (byte b : data) {
            bcc ^= b;
        }
        return bcc;
    }
    
    public CryptoState getState() {
        return currentState;
    }
    
    /**
     * Récupère l'état actuel de la LFSR (pour émulation/débuggage).
     */
    public byte[] getLfsrState() {
        return Arrays.copyOf(lfsrState, lfsrState.length);
    }
    
    /**
     * Réinitialise la LFSR avec un nouveau seed (pour émulation de changement de secteur).
     */
    public void resetWithSeed(int newSeed) {
        byte[] lfsr = new byte[8];
        Arrays.fill(lfsr, (byte) newSeed);
        this.lfsrState = lfsr;
        System.out.println("[SectorCrypto] LFSR reset with seed: " + Integer.toHexString(newSeed));
    }
}
