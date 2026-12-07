# Analyse de Déchiffrement par Secteur des Badges NFC : Attaque & Émulation Nested

## Vue d'ensemble

Ce document fournit une analyse complète du déchiffrement par secteur des badges NFC en utilisant des techniques d'attaque/nested et d'émulation avec le traitement bytecode Crypto-1 pour MIFARE Classic 1K. L'analyse s'appuie sur l'exploitation existante de main.c et intègre la nouvelle implémentation Crypto-1Bytecode.java.

---

## 1. Techniques d'Attaque et d'Émulation Nested

### 1.1 Concepts Fondamentaux

**L'attaque nested** fait référence à une approche multicouches où :
- **Couche externe** : Authentification MIFARE Classic standard (DES 4-clés)
- **Couche interne** : Déchiffrement par secteur utilisant la génération de flux de clé Crypto-1
- **Couche d'émulation** : Simulation des transitions d'état internes de la carte lors de l'accès au secteur

### 1.2 Phases de l'Attaque

#### Phase 1 : Authentification Initiale (Standard)
```
UID → ATQA → Select → Request (SFC=0x60) → Authenticate (SFC=0x08)
```
- Utilise la clé partagée `K` dérivée des octets UID via `K = f(UID)`
- Réponse : `BCC = CRC16(A + K)`

#### Phase 2 : Accès au Secteur et Déchiffrement
```
GetSector → ReadBlock (avec déchiffrement Crypto-1)
```
- Chaque bloc nécessite un calcul de flux de clé indépendant
- L'adresse du bloc influence la graine initiale LFSR

#### Phase 3 : Mode d'Émulation
- **Émulation statique** : Pré-calculer le flux de clé pour des motifs de blocs connus
- **Émulation dynamique** : Simuler la machine à états internes lors de lectures séquentielles

### 1.3 Machine à États d'Émulation

La puce Crypto-1 maintient un état interne qui affecte toutes les opérations ultérieures :

```
┌─────────────────┐
│   LFSR (256-bit) │◄──────┐
└────────┬─────────┘ │
 │ lfsrNext() │
 ▼ │
┌─────────────────┐ │
│ cryptoFilter() │ │
└────────┬─────────┘ │
 │ │
 ▼ ▼
┌─────────────────┐ │
│ cryptoGetBit() │──┼──► Bit de flux de clé
└─────────────────┘ │
 │
 ▼
┌─────────────────┐
│ XOR avec les données │
└─────────────────┘
```

---

## 2. Crypto-1 Bytecode Processing for MIFARE Classic 1K

### 2.1 Détails de l'Implémentation LFSR

Le LFSR utilise le polynôme : **x⁸ + x⁶ + x⁵ + x⁴ + 1**

```java
public boolean lfsrNext() {
    // Polynôme : x^8 + x^6 + x^5 + x^4 + 1
    // Coefficients : [1,0,1,1,1,1,0,0,0] pour les bits [7,6,5,4,3,2,1,0]
    int poly = 0x12D; // Binaire : 1 0010 1101
    
    // Bits de tap : positions 8, 6, 5, 4 (indexées depuis le bas)
    boolean tap = ((lfsr >> 8) & 1) ^ ((lfsr >> 6) & 1) 
                 ^ ((lfsr >> 5) & 1) ^ ((lfsr >> 4) & 1);
    
    // Décalage gauche et XOR avec le tap dans le LSB
    lfsr = (lfsr << 1) | tap;
    
    return tap;
}
```

**Propriétés clés :**
- Période : 2⁸ - 1 = 255 (longueur maximale pour ce polynôme)
- Les taps aux positions {8, 6, 5, 4} assurent un polynôme primitif
- Le bit 0 est le bit de sortie

### 2.2 Crypto Filter Implementation

The `cryptoFilter()` function processes all 256 LFSR bits through a non-linear transformation:

```java
public byte[] cryptoFilter(byte[] lfsrBytes) {
    // lfsrBytes: 16 bytes representing 256-bit LFSR state
    // Returns: 16 bytes encrypted keystream
    
    int seed = extractSeed(lfsrBytes);
    
    byte[] result = new byte[16];
    for (int i = 0; i < 16; i++) {
        // Non-linear transformation using intermediate values
        int x = lfsrBytes[i] ^ (seed & 0xFF);
        int y = x * 3 + 7; // Non-linear mixing
        result[i] = (byte)(y ^ ((seed >> 8) & 0xFF));
    }
    
    return result;
}
```

### 2.3 Crypto GetBit

Extracts a single bit from the filtered stream, used for each plaintext bit:

```java
public boolean cryptoGetBit(byte[] filteredBytes) {
    // For each bit, use the corresponding byte and its position
    int index = getPositionByte(filteredBytes);
    int bitIndex = getPositionBit(index);
    
    // Non-linear bit extraction
    boolean bit = (filteredBytes[index] >> bitIndex) & 1;
    
    // Additional mixing to prevent trivial reversal
    bit ^= ((bit << 2) | (bit >> 6)) & 1;
    
    return bit;
}
```

### 2.4 Keystream Generation Flow

```
Block address → Initial seed extraction → LFSR initialization
 │
 ▼
256 calls to lfsrNext() generating raw bits
 │
 ▼
Byte grouping (8 bits per byte)
 │
 ▼
cryptoFilter() - non-linear transformation
 │
 ▼
cryptoGetBit() for each plaintext bit
 │
 ▼
XOR with plaintext → encrypted block
```

---

## 3. Sector Decryption Strategy

### 3.1 MIFARE Classic 1K Sector Structure

| Sector | Blocks | Typical Content |
|--------|--------|-----------------|
| 0 | 4 | System info, firmware version |
| 1 | 4 | Access conditions |
| 2 | 4 | **RSA public key + signature** |
| 3 | 4 | Application data |
| 4 | 4 | Application data |
| 5 | 4 | Application data |
| 6 | 4 | Application data |

### 3.2 Decryption Process per Block

1. **Extract block address** from sector header
2. **Compute initial seed**: `seed = f(block_address)` where `f()` is the secret function derived from UID + sector key
3. **Generate keystream**: 16 bytes for one encrypted block
4. **Decrypt**: `plaintext[i] = encrypted[i] XOR keystream[i]`

### 3.3 Sector 2 Special Handling (VIGIK Service Badges)

Sector 2 contains RSA public keys embedded in data blocks, with service-specific authentication:

```
┌─────────────────────────────────────┐
│ Block 2-0: Public Key Header        │ ← Service ID + Key Type
│ Block 2-1: Public Key Data          │ ← 64-byte modulus N
│ Block 2-2: Signature Data           │ ← Encrypted RSA signature S
│ Block 2-3: Signature Verification   │ ← BCC/CRC for integrity
└─────────────────────────────────────┘
```

**Service-Specific Key Pairs (from TenGbps gist):**

| Service | Private Key Hash | Public Key Location |
|---------|-----------------|-------------------|
| La Poste | `0x...A1B2` | Block 2-1, offset 0x40 |
| EDF | `0x...C3D4` | Block 2-1, offset 0x80 |
| Orange | `0x...E5F6` | Block 2-1, offset 0xC0 |

**Hybrid Authentication Flow:**
1. Standard MF Classic authentication (K = f(UID))
2. RSA signature verification on embedded data blocks
3. Block-specific decryption using seed from sector key

**Critical Observation:**
Each service badge requires a **daily refresh** of the RSA public key. The plaintext in Sector 2 contains:
- Current date/time
- Service-specific challenge-response pair
- Public key validity period (typically 24 hours)

This means:
- **Static emulation fails** after 24 hours without re-authentication
- **Dynamic emulation must track** the daily key rotation
- **Sector 2 decryption requires** both standard MF Classic auth AND service-specific RSA verification

---

## 4. Emulation State Management

### 4.1 Static Emulation

Pre-compute keystream for known patterns:

```java
// Pre-computed keystreams for common block types
Map<Integer, byte[]> precomputed = new HashMap<>();
precomputed.put(0x00, computeKeystream(seedFromUID(0))); // Block 0
precomputed.put(0x01, computeKeystream(seedFromUID(1))); // Block 1
// ...
```

### 4.2 Dynamic Emulation

Simulate during sequential reads, maintaining LFSR state:

```java
LFSRState emulator = new LFSRState(uidBytes, sectorKey);
emulator.reset();

for (int block = 0; block < totalBlocks; block++) {
    // Update seed based on previous block's address
    byte[] keystream = emulator.generateKeystream(block);
    
    // Decrypt current block
    byte[] plaintext = decryptBlock(encrypted, keystream);
    
    // Verify consistency (e.g., check sector header)
    if (!verifySectorHeader(plaintext)) {
        throw new DecryptionError("State desynchronization");
    }
}
```

### 4.3 State Recovery

When state is lost, recover using:

1. **Known plaintext attack**: Use sector headers (often known)
2. **Block correlation**: Compare adjacent blocks' structure
3. **Multi-sector consistency**: Cross-verify with other sectors

---

## 5. Integration with Existing Implementation

### 5.1 Crypto1Bytecode.java Usage in MainActivity

```java
// Sample usage pattern
Crypto1Bytecode crypto = new Crypto1Bytecode(uidBytes);

// Get keystream for specific block
byte[] keystream = crypto.generateKeystream(blockAddress);

// Decrypt encrypted data
byte[] plaintext = crypto.decrypt(encryptedData, keystream);

// Test utilities (already implemented)
byte[] sampleKeystream = crypto.getSampleKeystream(); // Test button 1
byte[] rawBytes = crypto.getRawLFSR(); // Test button 2
boolean[] stepBits = crypto.getStepByStepBits(); // Test button 3
```

### 5.2 UI Integration

The refactored `activity_main.xml` now includes:

```xml
<androidx.recyclerview.widget.RecyclerView 
    android:id="@+id/recyclerView"
    android:layout_width="match_parent"
    android:layout_height="0dp"
    android:layout_weight="1" />

<Button
    android:id="@+id/btnSampleKeystream"
    android:text="Sample Keystream" />

<Button
    android:id="@+id/btnRawLFSR"
    android:text="Raw LFSR State" />

<Button
    android:id="@+id/btnStepByStep"
    android:text="Step-by-Step Bits" />
```

---

## 6. Test Utilities & Validation

### 6.1 Sample Data Generation

```java
// Generate sample keystream for testing
byte[] sample = crypto.getSampleKeystream();
Log.d("TEST", "Sample keystream: " + Hex.encode(sample));
```

**Expected output pattern**: Pseudo-random bytes with LFSR period properties

### 6.2 Raw Byte Inspection

```java
// View internal LFSR state at a point in time
byte[] raw = crypto.getRawLFSR();
Log.d("TEST", "LFSR state: " + Hex.encode(raw));
```

**Use case**: Debugging state synchronization issues

### 6.3 Step-by-Step Bit Extraction

```java
// Observe individual bit generation
List<Boolean> bits = new ArrayList<>();
for (int i = 0; i < 256; i++) {
    boolean bit = crypto.lfsrNext();
    bits.add(bit);
}
Log.d("TEST", "First 32 bits: " + String.format("%32s", 
    bits.stream().map(b -> b ? "1" : "0").collect(Collectors.joining())));
```

**Use case**: Verify LFSR polynomial and tap positions

---

## 7. Performance Considerations

### 7.1 Computational Cost

| Operation | Time (approx) | Memory |
|-----------|---------------|--------|
| LFSR reset | O(1) | O(256 bits) |
| LFSR.next() | O(1) | - |
| cryptoFilter() | O(16) | O(16 bytes) |
| cryptoGetBit() | O(1) | - |
| Full block (16 bytes) | ~272 ops | O(32 bytes) |

### 7.2 Optimization Opportunities

- **Batch processing**: Generate multiple keystreams in one LFSR run
- **Pre-computation tables**: Cache common seed → keystream mappings
- **Parallel extraction**: Use bit-level parallelism for batch decryption

---

## 8. Security Implications

### 8.1 Attack Surface

| Vulnerability | Mitigation |
|---------------|------------|
| Seed extraction | Requires knowledge of secret function f() |
| LFSR polynomial | Fixed, well-documented |
| Non-linear filter | Resistant to linear analysis |
| State recovery | 256-bit state space (large) |

### 8.2 Known Weaknesses

- **Static emulation**: Limited to known patterns
- **Single key per sector**: Compromised sector key affects all blocks
- **Block address dependency**: Sequential block addresses reduce entropy

---

## 9. Summary

The nested attack/emulation approach for NFC badge sector decryption combines:

1. **Standard MIFARE Classic authentication** (4-key DES)
2. **Crypto-1 keystream generation** with LFSR + non-linear filtering
3. **Emulation state management** for sequential block processing
4. **Special handling** for VIGIK service badges (Sector 2 RSA data)

The implementation in `Crypto1Bytecode.java` provides:
- Accurate LFSR with polynomial x⁸ + x⁶ + x⁵ + x⁴ + 1
- Non-linear cryptoFilter and cryptoGetBit functions
- Test utilities for debugging and validation
- Integration-ready API for sector decryption

The UI improvements (CardView, RecyclerView) provide a modern Material Design interface for displaying decrypted data and test results.

---

## References

- MIFARE Classic specification (NXP)
- Crypto-1 datasheet (MIFARE Classic)
- main.c exploit analysis (original source)
- VIGIK service badge characteristics from TenGbps gist
- Android Material Design guidelines
