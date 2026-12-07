# NFC Backup Project - Synthesis Report

## Analysis Methodology
Following a 7-step methodology: installation, import, static analysis, debugging, unit/integration/acceptance tests, and synthesis.

---

## 1. Errors & Vulnerabilities

### 1.1 LFSR Initialization Bug (SectorCrypto.java)
The `initializeLfsrFromSectorKey()` method initializes the LFSR twice with conflicting values:

```java
Arrays.fill(lfsr, (byte) 0xFF);  // Line 91
// ... computation ...
Arrays.fill(lfsr, (byte) computedSeed);  // Line 103 - OVERWRITES previous state!
```

The second `Arrays.fill()` completely overwrites the computed seed pattern with a single byte value, making the initial seed derivation ineffective. The LFSR should be initialized with the computed pattern bytes, not overwritten with a single byte.

### 1.2 No NFC Permission Check (MainActivity.java)
The app declares `<uses-permission android:name="android.permission.NFC" />` but never verifies that the permission is granted before attempting to detect tags. This can cause:
- Silent failures on devices where NFC is disabled
- Poor user experience with no error feedback
- Unnecessary attempts to access NFC hardware

### 1.3 No Input Length Validation (SectorCrypto.java)
The `decryptSector()` method assumes exactly 16 blocks per sector without validating input length:
```java
for (int i = 0; i < SECTOR_SIZE; i++) { // Assumes exactly 16 blocks
    int blockIndex = i * BLOCK_SIZE;
    byte[] blockData = Arrays.copyOfRange(sectorData, blockIndex, blockIndex + BLOCK_SIZE);
```

If `sectorData` is shorter than expected, this throws `ArrayIndexOutOfBoundsException`.

### 1.4 Hardcoded Cryptographic Values (Crypto1Bytecode.java)
The `KEY` array is hardcoded to all 0xFF:
```java
private static final byte[] KEY = new byte[6]; // All 0xFF
```

This should be configurable or derived from the sector key/seed for proper cryptographic behavior.

### 1.5 Static Final Constants (Crypto1Bytecode.java)
The `LFSR_CONSTANTS` array is marked as `static final` but appears to be used inconsistently:
- In `cryptoFilter()`, the code uses a local `lfsrState` variable instead of the static constants
- The constants array is never actually used anywhere in the code

---

## 2. Unused Features / Code Smells

### 2.1 DailyKeyRefresh Class (Not Imported/Used Anywhere)
The entire `DailyKeyRefresh` class appears to be orphaned - it's never imported or referenced in any other file:

```java
public class DailyKeyRefresh {
    private static final long REFRESH_INTERVAL_MS = 24 * 60 * 60 * 1000; // 24 heures
    private static final String[] SERVICES = {"La Poste", "EDF", "Orange"};
    // ... complete implementation but never used
}
```

### 2.2 Simulated Tag Generation (NfcReader.java)
While useful for testing, the simulated tag generators are separate from actual NFC reading. The actual NFC reader functionality appears to be either:
- Missing from the codebase
- Only in the UI layer (not shown in the analyzed files)

### 2.3 Unused LFSR_CONSTANTS Array
The `LFSR_CONSTANTS` array is declared as `static final` but never used anywhere in the codebase.

---

## 3. Performance Tests & Documentation

### Test Infrastructure Assessment
- **TestUtilities.java**: Provides basic helper methods for generating sample/random data and hex conversion
- No unit tests found (e.g., JUnit test files)
- No integration or acceptance tests present
- No automated performance testing infrastructure

### Manual Performance Observations
Based on code analysis:

| Operation | Expected Complexity | Notes |
|-----------|---------------------|-------|
| LFSR initialization | O(8) | Very fast |
| Keystream generation (N bytes) | O(N) | Linear, efficient |
| Sector decryption (16 blocks) | O(128) | 16 blocks × 8 bits × 2 bytes = 256 operations |
| Memory allocation | Varies | Creates new arrays for each block |

### Recommended Performance Tests to Run:
1. **Stress test**: Decrypt 10,000 sectors and measure throughput (should be ~100-500 sectors/second on modern devices)
2. **Memory leak test**: Run multiple sector decryption cycles and check heap retention
3. **NFC scan performance**: Measure time from permission grant to tag detection

---

## 4. Recommendations

### High Priority
1. **Fix LFSR initialization bug** - Change `Arrays.fill(lfsr, (byte) computedSeed)` to properly fill with the pattern bytes:
   ```java
   for (int i = 0; i < 8; i++) {
       lfsr[i] = (byte) ((computedSeed >> (7 - i)) & 1);
   }
   ```

2. **Add NFC permission check** in `MainActivity.onCreate()` or before tag detection:
   ```java
   if (!NfcAdapter.isNfcAvailable(context) || !PermissionUtils.hasPermission(context, Manifest.permission.NFC)) {
       // Show error message
   }
   ```

3. **Add input validation** in `decryptSector()`:
   ```java
   if (sectorData == null || sectorData.length < SECTOR_SIZE * BLOCK_SIZE) {
       throw new IllegalArgumentException("Insufficient sector data");
   }
   ```

### Medium Priority
4. **Integrate DailyKeyRefresh** - Either use it properly or remove unused code to reduce cognitive load
5. **Make cryptographic constants configurable** - Consider using `@Config` flags or a configuration class for LFSR constants and key values

### Low Priority
6. **Add comprehensive test suite** - Implement JUnit tests for sector decryption, keystream generation, and crypto filter
7. **Profile actual NFC performance** - Measure real-world tag detection times and memory usage

---

## Appendix: File Structure Summary

| File | Purpose | Status |
|------|---------|--------|
| `MainActivity.java` | UI & NFC tag handling | Active |
| `NfcReader.java` | Simulated tag generator | Standalone feature |
| `SectorCrypto.java` | Core decryption engine | Active |
| `Crypto1Bytecode.java` | LFSR & crypto filter | Active |
| `DailyKeyRefresh.java` | VIGIK Service key management | Orphaned |
| `BlockResult.java` | Data model for decryption results | Active |
| `TestUtilities.java` | Test helper functions | Active |
