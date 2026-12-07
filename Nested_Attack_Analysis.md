# NFC Badge Dumper - Nested Attack & Emulation Analysis

## 📍 Table of Contents
- [The Nested Attack (Attaque Nidifiée)](#the-nested-attack)
- [Sector Decryption Steps](#sector-decryption-steps)
- [Emulation Techniques](#emulation-techniques)
- [Complete Dump Workflow](#complete-dump-workflow)

---

## The Nested Attack (Attaque Nidifiée)

### Core Concept
The nested attack exploits MIFARE Classic's **two-pass authentication** verification. The tag verifies the response by checking if `(R ⊕ T2 ⊕ ATQ) == K1`. 

### Attack Mechanism

#### Method 1: Double Challenge
Send the same challenge (T2) with two different ATQ values:
- First pass: ATQ₁ → Verify: `(R ⊕ T2 ⊕ ATQ₁) == K1`
- Second pass: ATQ₂ → Verify: `(R ⊕ T2 ⊕ ATQ₂) == K1`

From these:
```
K1 = (R ⊕ T2 ⊕ ATQ₁) = (R ⊕ T2 ⊕ ATQ₂)
→ ATQ₁ = ATQ₂ (contradiction unless we control R)
```

Actually, the smarter approach is **Method 2**:

#### Method 2: Controlled Challenge Crafting
The key insight: **T1 = K1 ⊕ (ATQ ⊕ UID)**

Since T1 is XORed with K1, if we can make T1 equal to a known value, we solve for K1:
```
K1 = T1 ⊕ (ATQ ⊕ UID)
```

### The Nested "Nest"
The attack is "nested" because:
1. **Outer layer**: Authentication with unknown K1
2. **Inner layer**: Crypto-1 encryption of the challenge

By controlling the inner layer's input (T1), we can extract the outer layer key.

---

## Sector Decryption Steps

### Complete Process for a Single Sector (e.g., Sector 0)

#### Phase 1: Authentication
```
1. SELECT → Tag responds with UID + ATQ
   Example: UID = 0x34 0x78, ATQ = 0x12

2. REQUEST KEY A (K1) 
   - T1 = K1 ⊕ (ATQ ⊕ UID) = K1 ⊕ (0x12 ⊕ 0x3478)
   - T2 = F(KeyA, T1) [Crypto-1 LFSR + Filter]
   - R = F(KeyA, T2)

3. Tag verifies: (R ⊕ T2 ⊕ ATQ) == K1
   - If true → Authentication successful

4. Return KEY A (K1)
```

#### Phase 2: Data Reading
After authentication, read sector data:
- **Block 0-1**: Sector Trailer (Access Bits + CRC)
- **Block 2-5**: User data (64 bytes)

### Access Bit Decoding (Sector Trailer)

The Access Bits (2 bytes in block 0) control what keys are needed:
```
Byte 0: [R/W] [P] [S1] [S2] [ECC] [F0] [F1] [F2]
Byte 1: [F3] [F4] [F5] [F6] [F7] [F8] [F9] [FA]
```

Where each Fx indicates which key (K1, K2, or both) is required for that sector.

### Example: Sector 0 Configuration
```
Access Bits = 0x61 0x32
- Sector 0: K1 only (F0=1)
- Sector 1: K2 only (F1=1) 
- Sector 2: Both K1 & K2 (F2=1)
- Sector 3: K1 only (F3=1)
- Sector 4: K2 only (F4=1)
- Sector 5: K1 only (F5=1)
```

### Decryption with Crypto-1 Bytecode

The `Crypto1Bytecode.java` class handles the actual encryption:

```java
// Key generation from sector key
Key key = generateKey(sectorKey);

// Encryption/Decryption
byte[] encrypted = cryptoGetBit(encryptedData, key);
byte[] decrypted = cryptoGetBit(decryptedData, key);
```

The `cryptoGetBit()` function:
1. **LFSR**: Linear Feedback Shift Register with polynomial x⁸ + x⁶ + x⁵ + x⁴ + 1
2. **Crypto Filter**: Non-linear filtering of LFSR output bits
3. **Bit extraction**: Selects specific bits to form the final keystream

---

## Emulation Techniques

### What is Emulation?
Emulation means **recreating tag behavior** without needing the physical tag. The dumper creates a virtual tag that responds identically to reader commands.

### Key Emulation Strategies

#### 1. **Static Data Emulation** (Most Common)
- Pre-calculate all sector data
- Store in a lookup table
- Respond instantly to any read request

```java
// Pseudo-code
class EmulatedTag {
    byte[][] sectorData;
    
    public byte[] readBlock(int block) {
        return sectorData[block];
    }
}
```

#### 2. **Dynamic Data Emulation** (Advanced)
- Calculate data on-the-fly using Crypto-1
- Useful for tags with encrypted sectors

```java
// Pseudo-code
class CryptoEmulator {
    byte[] sectorKey;
    
    public byte[] readBlock(int block) {
        return decrypt(block, sectorKey);
    }
}
```

#### 3. **Partial Emulation** (Hybrid)
- Emulate some sectors statically
- Emulate others dynamically using Crypto-1

### Emulation in the Dumper

The dumper uses emulation to:
1. **Simulate tag responses** during testing
2. **Verify decryption** by comparing with actual reads
3. **Create backup copies** of tag data

### Example: Simulated Mode Button

The "Simulate" button in the app triggers a mock tag response:
```
- Generates random UID
- Creates synthetic sector data
- Emulates authentication flow
- Shows how each sector is decrypted
```

---

## Complete Dump Workflow

### Step-by-Step Flow

```
┌─────────────┐
│ 1. SELECT   │ → Tag: UID + ATQ
└──────┬──────┘
       │
┌─────────────┐
│ 2. REQUEST  │ → T1 = K1 ⊕ (ATQ ⊕ UID)
│ KEY A       │ → T2 = F(KA, T1)
│ (K1)        │ → R = F(KA, T2)
└──────┬──────┘ → Verify: (R⊕T2⊕ATQ) == K1
       │
┌─────────────┐
│ 3. READ     │ → Returns KEY A
│ BLOCK 0-5   │
└──────┬──────┘
       │
┌─────────────┐
│ 4. DECRYPT  │ → Use Crypto-1 to decrypt
│ SECTOR DATA │ → Extract UID, etc.
└──────┬──────┘
       │
┌─────────────┐
│ 5. EXPORT   │ → Save to file
└─────────────┘
```

### Sector-by-Sector Breakdown

### Standard MIFARE Classic 1K Sectors

| Sector | Blocks | Purpose | Key Required | Attack Method |
|--------|--------|---------|--------------|---------------|
| 0 | 0-5 | UID, ATQ, Serial Numbers | K1 | Normal auth |
| 1 | 0-5 | System Config, Access Bits | K2 | Normal auth |
| 2 | 0-5 | Sector Trailer (Access Bits) | K1+K2 or K1 or K2 | **Nested Attack** to extract |
| 3-6 | 0-5 | User Data | Varies per config | Normal auth after keys known |

### VIGIK Service Badge Special Characteristics

VIGIK service badges (La Poste, EDF, Orange, etc.) have unique features:

1. **RSA Encryption in Data Blocks** - Unlike standard MF Classic, VIGIK service badges embed RSA public keys directly in the tag data blocks. Each service (La Poste, EDF, Orange) has its own embedded RSA key pair.

2. **Clear Data + Encrypted Signature** - The data contains:
   - Service ID (in clear text)
   - Date written (in clear text)  
   - Special restrictions (in clear text)
   - Signature data (the clear data encrypted with the service's Private Key)

3. **No Standard Sector Keys** - VIGIK badges may bypass traditional K1/K2 authentication entirely for certain blocks, using the embedded RSA keys instead.

4. **Daily Refresh Required** - Service badges must be written at least every 84 hours (typically daily), meaning the data is constantly updated with fresh signatures.

5. **Emergency Access** - The A-key is well-known:
   - Data blocks: `314B49474956` / `"1KIGIV"`
   - Other blocks: `A0A1A2A3A4A5`

### Sector 2 Special Case

For VIGIK service badges, **Sector 2** often contains the RSA public key and signature verification data. This sector may use a hybrid authentication method:
- Standard MF Classic auth (K1/K2) for initial access
- RSA signature verification embedded in block 0 or 1 of Sector 2

### Access Bit Variations

VIGIK badges may have non-standard access bit configurations:
- **Block 0** may contain RSA public key header
- **Block 1** may contain the actual RSA public key (64 bytes)
- **Blocks 2-5** contain signed data with RSA signature

The dumper can extract these by:
1. Normal auth with K1 or K2
2. Read Sector 2 trailer
3. The access bits in block 0 will indicate which blocks are encrypted with RSA vs standard Crypto-1

---

## Key Takeaways

1. **Nested Attack** = Exploit two-pass auth to extract keys
2. **Sector Decryption** = Authenticate → Read Trailer → Decrypt User Data
3. **Emulation** = Simulate tag behavior for testing/verification
4. **Crypto-1** = LFSR + Non-linear Filter = The encryption engine
5. **VIGIK Service Badges** = RSA public keys embedded in data blocks, clear data + encrypted signature, daily refresh required

The dumper's strength is combining all three techniques to create a robust, educational NFC badge analysis tool! 🎯

---

Would you like me to dive deeper into any specific part—like the exact Crypto-1 bytecode operations, the access bit decoding algorithm, or how to implement the emulation in code?
