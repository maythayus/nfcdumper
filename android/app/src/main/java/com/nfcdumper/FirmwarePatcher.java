package com.nfcdumper;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Patches the S3NRN82 bootloader ROM image.
 *
 * Known patches:
 *   - CPSID I (0xB672) -> NOP (0xBF00) : disable interrupt masking
 *   - Custom shellcode injection at a given address
 *   - Vector table modification (redirect handlers)
 *
 * All operations work on a byte[] copy; call apply() to write the patched ROM.
 */
public final class FirmwarePatcher {

    // Thumb-2 opcodes (little-endian)
    private static final byte[] CPSID_I = {(byte) 0x72, (byte) 0xB6};
    private static final byte[] NOP     = {(byte) 0x00, (byte) 0xBF};

    private final Context context;
    private byte[] rom;
    private final List<PatchRecord> patches = new ArrayList<>();

    public FirmwarePatcher(Context context) {
        this.context = context;
    }

    /** Load ROM from app-internal storage (pulled dump). */
    public boolean loadFromInternal() {
        File f = new File(context.getFilesDir(), "rom_dump.bin");
        if (!f.exists()) return false;
        try {
            rom = readAllBytes(f);
            return rom.length > 0;
        } catch (IOException e) {
            return false;
        }
    }

    /** Load reference ROM from assets. */
    public boolean loadFromAsset(String assetName) {
        try (InputStream is = context.getAssets().open(assetName)) {
            rom = readAllBytes(is);
            return rom.length > 0;
        } catch (IOException e) {
            return false;
        }
    }

    /** Load from raw byte array. */
    public void loadFromBytes(byte[] data) {
        rom = Arrays.copyOf(data, data.length);
    }

    public byte[] getRom() {
        return rom;
    }

    public int getRomSize() {
        return rom != null ? rom.length : 0;
    }

    public List<PatchRecord> getPatches() {
        return patches;
    }

    // --- Patch operations ---

    /** Find and replace all CPSID I instructions with NOP. Returns count of patches. */
    public int patchCpsidToNop() {
        if (rom == null) return 0;
        int count = 0;
        for (int i = 0; i <= rom.length - 2; i++) {
            if (rom[i] == CPSID_I[0] && rom[i + 1] == CPSID_I[1]) {
                byte[] old = Arrays.copyOfRange(rom, i, i + 2);
                rom[i]     = NOP[0];
                rom[i + 1] = NOP[1];
                patches.add(new PatchRecord(i, old, NOP.clone(),
                        "CPSID I -> NOP"));
                count++;
            }
        }
        return count;
    }

    /** Write a 32-bit word (little-endian) at the given offset. */
    public boolean writeWord(int offset, long value, String description) {
        if (rom == null || offset < 0 || offset + 4 > rom.length) return false;
        byte[] old = Arrays.copyOfRange(rom, offset, offset + 4);
        rom[offset]     = (byte)(value & 0xFF);
        rom[offset + 1] = (byte)((value >> 8) & 0xFF);
        rom[offset + 2] = (byte)((value >> 16) & 0xFF);
        rom[offset + 3] = (byte)((value >> 24) & 0xFF);
        byte[] nw = Arrays.copyOfRange(rom, offset, offset + 4);
        patches.add(new PatchRecord(offset, old, nw, description));
        return true;
    }

    /** Inject a Thumb shellcode blob at the given offset. */
    public boolean injectShellcode(int offset, byte[] shellcode, String description) {
        if (rom == null || offset < 0 || offset + shellcode.length > rom.length) return false;
        byte[] old = Arrays.copyOfRange(rom, offset, offset + shellcode.length);
        System.arraycopy(shellcode, 0, rom, offset, shellcode.length);
        patches.add(new PatchRecord(offset, old, shellcode.clone(), description));
        return true;
    }

    /**
     * Redirect a vector table entry to a new handler address.
     * Index 0 = SP, 1 = Reset, 2 = NMI, 3 = HardFault, ...
     * For Thumb handlers, addr should have bit 0 set.
     */
    public boolean redirectVector(int vectorIndex, long newAddr, String description) {
        int offset = vectorIndex * 4;
        return writeWord(offset, newAddr,
                String.format(Locale.US, "Vector[%d] -> 0x%08X: %s",
                        vectorIndex, newAddr, description));
    }

    /** Revert all patches (restore original bytes). */
    public void revertAll() {
        for (int i = patches.size() - 1; i >= 0; i--) {
            PatchRecord p = patches.get(i);
            System.arraycopy(p.oldBytes, 0, rom, p.offset, p.oldBytes.length);
        }
        patches.clear();
    }

    // --- I/O ---

    /** Save the patched ROM to app-internal storage. */
    public File saveToInternal(String filename) throws IOException {
        if (rom == null) throw new IOException("No ROM loaded");
        File out = new File(context.getFilesDir(), filename);
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(rom);
        }
        return out;
    }

    /** Push the patched ROM to a path on-device via su. */
    public boolean pushToDevice(String devicePath) {
        try {
            File temp = saveToInternal("patched_rom.bin");
            String cmd = "cp " + temp.getAbsolutePath() + " " + devicePath
                    + " && chmod 644 " + devicePath;
            Process su = Runtime.getRuntime().exec(new String[]{"su", "-c", cmd});
            return su.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    // --- Diff / summary ---

    /** Produce a human-readable patch summary. */
    public String getSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append(String.format(Locale.US, "ROM: %d octets, %d patch(es)\n\n",
                rom != null ? rom.length : 0, patches.size()));
        for (int i = 0; i < patches.size(); i++) {
            PatchRecord p = patches.get(i);
            sb.append(String.format(Locale.US, "#%d  0x%04X (%d octets): %s\n",
                    i + 1, p.offset, p.oldBytes.length, p.description));
            sb.append("  - ").append(bytesToHex(p.oldBytes)).append('\n');
            sb.append("  + ").append(bytesToHex(p.newBytes)).append('\n');
        }
        return sb.toString();
    }

    // --- Helpers ---

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02X ", b & 0xFF));
        }
        return sb.toString().trim();
    }

    private static byte[] readAllBytes(File f) throws IOException {
        try (FileInputStream fis = new FileInputStream(f)) {
            return readAllBytes(fis);
        }
    }

    private static byte[] readAllBytes(InputStream is) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = is.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    /** Record of a single patch applied to the ROM. */
    public static final class PatchRecord {
        public final int offset;
        public final byte[] oldBytes;
        public final byte[] newBytes;
        public final String description;

        PatchRecord(int offset, byte[] oldBytes, byte[] newBytes, String description) {
            this.offset = offset;
            this.oldBytes = oldBytes;
            this.newBytes = newBytes;
            this.description = description;
        }
    }
}
