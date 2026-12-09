package com.nfcdumper;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.util.Locale;

/**
 * Firmware analysis and patching UI.
 *
 * Shows vector table, known functions, memory map.
 * Allows applying standard patches (CPSID->NOP, vector redirect).
 */
public class AnalysisActivity extends Activity {

    // S3NRN82 known function addresses (Thumb, LSB set)
    private static final long[][] KNOWN_FUNCTIONS = {
        {0x00C0, 0x0151, 0},  // hw_init
        {0x0152, 0x01A7, 0},  // boot_decision
        {0x01A8, 0x02F3, 0},  // IRQ handlers
        {0x02F4, 0x032F, 0},  // system_restart
        {0x0330, 0x037F, 0},  // normal_boot
        {0x0380, 0x0E09, 0},  // NCI/crypto
        {0x0E0A, 0x0F67, 0},  // i2c_init
        {0x0F68, 0x1007, 0},  // i2c_full_init
        {0x1008, 0x1033, 0},  // flash_write
        {0x1034, 0x1093, 0},  // flash_erase_page
        {0x193A, 0x1D87, 0},  // init_all
    };

    private static final String[] FUNCTION_NAMES = {
        "hw_init", "boot_decision", "IRQ handlers", "system_restart",
        "normal_boot", "NCI/crypto", "i2c_init", "i2c_full_init",
        "flash_write", "flash_erase_page", "init_all"
    };

    private static final int VECTOR_COUNT = 48;

    private TextView infoText, vectorText, funcText, patchText;
    private ScrollView mainScroll;
    private Button loadBtn, patchCpsidBtn, patchSaveBtn, viewHexBtn;
    private final Handler ui = new Handler(Looper.getMainLooper());

    private FirmwarePatcher patcher;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_analysis);

        infoText     = findViewById(R.id.anInfoText);
        vectorText   = findViewById(R.id.anVectorText);
        funcText     = findViewById(R.id.anFuncText);
        patchText    = findViewById(R.id.anPatchText);
        mainScroll   = findViewById(R.id.anMainScroll);
        loadBtn      = findViewById(R.id.anLoadButton);
        patchCpsidBtn= findViewById(R.id.anPatchCpsidButton);
        patchSaveBtn = findViewById(R.id.anPatchSaveButton);
        viewHexBtn   = findViewById(R.id.anViewHexButton);

        patcher = new FirmwarePatcher(this);
        setPatchEnabled(false);

        loadBtn.setOnClickListener(v -> loadRom());
        patchCpsidBtn.setOnClickListener(v -> applyCpsidPatch());
        patchSaveBtn.setOnClickListener(v -> savePatchedRom());

        viewHexBtn.setOnClickListener(v ->
            startActivity(new android.content.Intent(this, RomViewActivity.class)));

        // Auto-load from internal storage
        File local = new File(getFilesDir(), "rom_dump.bin");
        if (local.exists() && local.length() > 0) {
            patcher.loadFromInternal();
            analyzeAndDisplay();
        }
    }

    private void setPatchEnabled(boolean enabled) {
        patchCpsidBtn.setEnabled(enabled);
        patchSaveBtn.setEnabled(enabled);
        viewHexBtn.setEnabled(enabled);
    }

    private void loadRom() {
        infoText.setText("Chargement...");
        loadBtn.setEnabled(false);

        new Thread(() -> {
            // Try internal (pulled dump) first
            boolean loaded = patcher.loadFromInternal();
            if (!loaded) {
                // Pull from device
                RomDumper dumper = new RomDumper(this, null);
                File pulled = dumper.pullDump();
                if (pulled != null) {
                    loaded = patcher.loadFromInternal();
                }
            }
            if (!loaded) {
                // Fall back to reference asset
                loaded = patcher.loadFromAsset("a10_bootloader.bin");
                if (loaded) {
                    ui.post(() -> infoText.setText("ROM de reference chargee (asset)"));
                }
            }

            if (!loaded) {
                ui.post(() -> {
                    infoText.setText("Aucun dump disponible");
                    loadBtn.setEnabled(true);
                });
                return;
            }

            analyzeAndDisplay();
            ui.post(() -> loadBtn.setEnabled(true));
        }).start();
    }

    private void analyzeAndDisplay() {
        if (patcher.getRom() == null) return;

        byte[] rom = patcher.getRom();
        int size = patcher.getRomSize();

        // Info
        String info = String.format(Locale.US,
                "S3NRN82 Bootloader ROM\n" +
                "Taille: %d octets (0x%04X)\n" +
                "Architecture: ARM Cortex-M0 (Thumb)\n" +
                "Chip ID: 0x82\n" +
                "RAM: 12KB @ 0x20000000-0x20003000\n" +
                "I2C slave: 0x40022000, addr 0x27, bus 5",
                size, size);

        // Vector table
        StringBuilder vt = new StringBuilder();
        int vectors = Math.min(VECTOR_COUNT, size / 4);
        for (int i = 0; i < vectors; i++) {
            long addr = readWord(rom, i * 4);
            String label = getVectorLabel(i);
            vt.append(String.format(Locale.US, "[%2d] 0x%03X: 0x%08X  %s\n",
                    i, i * 4, addr, label));
        }

        // Functions
        StringBuilder fn = new StringBuilder();
        for (int i = 0; i < KNOWN_FUNCTIONS.length; i++) {
            long start = KNOWN_FUNCTIONS[i][0];
            long end   = KNOWN_FUNCTIONS[i][1];
            int fsize  = (int)(end - start + 1);
            fn.append(String.format(Locale.US,
                    "0x%04X-0x%04X  (%4d B)  %s\n",
                    start, end, fsize, FUNCTION_NAMES[i]));
        }

        // CPSID scan
        int cpsidCount = 0;
        StringBuilder cpsidLocs = new StringBuilder();
        for (int i = 0; i <= rom.length - 2; i++) {
            if (rom[i] == (byte) 0x72 && rom[i + 1] == (byte) 0xB6) {
                cpsidCount++;
                cpsidLocs.append(String.format(Locale.US, "  0x%04X\n", i));
            }
        }
        String cpsid = cpsidCount + " instruction(s) CPSID I trouvee(s):\n" + cpsidLocs;

        // Patch status
        String patchStatus = patcher.getPatches().isEmpty()
                ? "Aucun patch applique"
                : patcher.getSummary();

        final String fInfo = info;
        final String fVt = vt.toString();
        final String fFn = fn.toString();
        final String fPatch = cpsid + "\n" + patchStatus;

        ui.post(() -> {
            infoText.setText(fInfo);
            vectorText.setText(fVt);
            funcText.setText(fFn);
            patchText.setText(fPatch);
            setPatchEnabled(true);
        });
    }

    private void applyCpsidPatch() {
        int count = patcher.patchCpsidToNop();
        if (count == 0) {
            patchText.setText("Aucune instruction CPSID I a patcher\n(deja patche ?)");
            return;
        }
        patchText.setText(patcher.getSummary());
        new AlertDialog.Builder(this)
                .setTitle("Patch applique")
                .setMessage(count + " CPSID I remplace(s) par NOP (0xBF00)")
                .setPositiveButton("OK", null)
                .show();
    }

    private void savePatchedRom() {
        if (patcher.getPatches().isEmpty()) {
            patchText.setText("Aucun patch a sauvegarder");
            return;
        }

        new AlertDialog.Builder(this)
                .setTitle("Sauvegarder le ROM patche")
                .setMessage("Enregistrer sous patched_rom.bin ?")
                .setPositiveButton("Sauvegarder", (d, w) -> {
                    try {
                        File out = patcher.saveToInternal("patched_rom.bin");
                        patchText.setText(patcher.getSummary()
                                + "\nSauvegarde: " + out.getAbsolutePath());
                    } catch (Exception e) {
                        patchText.setText("Erreur: " + e.getMessage());
                    }
                })
                .setNegativeButton("Annuler", null)
                .show();
    }

    private static String getVectorLabel(int index) {
        switch (index) {
            case 0:  return "Initial SP (0x20003000)";
            case 1:  return "Reset";
            case 2:  return "NMI";
            case 3:  return "HardFault";
            case 4: case 5: case 6: case 7: case 8:
            case 9: case 10:
                     return "(Reserved)";
            case 11: return "SVCall";
            case 12: case 13:
                     return "(Reserved)";
            case 14: return "PendSV";
            case 15: return "SysTick";
            default: return "IRQ" + (index - 16);
        }
    }

    private static long readWord(byte[] data, int offset) {
        if (offset + 3 >= data.length) return 0;
        return ((long)(data[offset] & 0xFF))
             | ((long)(data[offset+1] & 0xFF) << 8)
             | ((long)(data[offset+2] & 0xFF) << 16)
             | ((long)(data[offset+3] & 0xFF) << 24);
    }
}
