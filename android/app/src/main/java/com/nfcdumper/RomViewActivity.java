package com.nfcdumper;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.View;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.util.Locale;

/**
 * Hex viewer for the S3NRN82 ROM dump.
 *
 * Displays 16 bytes per line: address | hex | ASCII
 * Highlights known regions (vector table, functions, padding).
 */
public class RomViewActivity extends Activity {

    private static final int BYTES_PER_LINE = 16;
    private static final int ROM_SIZE = 8192;

    // Known region boundaries
    private static final int VECTOR_TABLE_END  = 0x00C0;
    private static final int CODE_END          = 0x1D88;
    private static final int PADDING_START     = 0x1D88;

    // Colors
    private static final int COLOR_VECTOR  = 0xFF1565C0; // blue
    private static final int COLOR_CODE    = 0xFF2E7D32; // green
    private static final int COLOR_PADDING = 0xFF757575; // grey
    private static final int COLOR_ADDR    = 0xFF6A1B9A; // purple
    private static final int COLOR_ASCII   = 0xFF8D6E63; // brown

    private TextView hexView, infoText;
    private ScrollView hexScroll;
    private Button loadButton, gotoVectorBtn, gotoCodeBtn, gotoPaddingBtn;
    private final Handler ui = new Handler(Looper.getMainLooper());

    private byte[] romData;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_romview);

        hexView       = findViewById(R.id.rvHexView);
        infoText      = findViewById(R.id.rvInfoText);
        hexScroll     = findViewById(R.id.rvHexScroll);
        loadButton    = findViewById(R.id.rvLoadButton);
        gotoVectorBtn = findViewById(R.id.rvGotoVector);
        gotoCodeBtn   = findViewById(R.id.rvGotoCode);
        gotoPaddingBtn= findViewById(R.id.rvGotoPadding);

        loadButton.setOnClickListener(v -> loadDump());

        gotoVectorBtn.setOnClickListener(v -> scrollToOffset(0));
        gotoCodeBtn.setOnClickListener(v -> scrollToOffset(VECTOR_TABLE_END));
        gotoPaddingBtn.setOnClickListener(v -> scrollToOffset(PADDING_START));

        setNavEnabled(false);

        // Auto-load if dump already pulled
        File local = new File(getFilesDir(), "rom_dump.bin");
        if (local.exists() && local.length() > 0) {
            loadFromFile(local);
        }
    }

    private void setNavEnabled(boolean enabled) {
        gotoVectorBtn.setEnabled(enabled);
        gotoCodeBtn.setEnabled(enabled);
        gotoPaddingBtn.setEnabled(enabled);
    }

    private void loadDump() {
        infoText.setText("Chargement...");
        loadButton.setEnabled(false);

        new Thread(() -> {
            // Pull from device first
            RomDumper dumper = new RomDumper(this, null);
            File local = dumper.pullDump();
            if (local == null) {
                // Try already-pulled file
                local = new File(getFilesDir(), "rom_dump.bin");
            }
            if (!local.exists() || local.length() == 0) {
                ui.post(() -> {
                    infoText.setText("Aucun dump disponible");
                    loadButton.setEnabled(true);
                });
                return;
            }
            loadFromFile(local);
        }).start();
    }

    private void loadFromFile(File f) {
        try (FileInputStream fis = new FileInputStream(f)) {
            romData = new byte[(int) f.length()];
            int read = fis.read(romData);
            if (read != romData.length) {
                romData = java.util.Arrays.copyOf(romData, read);
            }
        } catch (IOException e) {
            ui.post(() -> infoText.setText("Erreur: " + e.getMessage()));
            return;
        }

        final SpannableStringBuilder sb = buildHexView(romData);
        final String info = buildInfo(romData);

        ui.post(() -> {
            hexView.setText(sb);
            infoText.setText(info);
            loadButton.setEnabled(true);
            setNavEnabled(true);
        });
    }

    private SpannableStringBuilder buildHexView(byte[] data) {
        SpannableStringBuilder sb = new SpannableStringBuilder();
        int lines = (data.length + BYTES_PER_LINE - 1) / BYTES_PER_LINE;

        for (int line = 0; line < lines; line++) {
            int offset = line * BYTES_PER_LINE;

            // Address
            String addr = String.format(Locale.US, "%04X  ", offset);
            int start = sb.length();
            sb.append(addr);
            sb.setSpan(new ForegroundColorSpan(COLOR_ADDR),
                    start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

            // Hex bytes
            int regionColor = getRegionColor(offset);
            start = sb.length();
            for (int i = 0; i < BYTES_PER_LINE; i++) {
                if (offset + i < data.length) {
                    sb.append(String.format(Locale.US, "%02X ", data[offset + i] & 0xFF));
                } else {
                    sb.append("   ");
                }
                if (i == 7) sb.append(" ");
            }
            sb.setSpan(new ForegroundColorSpan(regionColor),
                    start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

            // ASCII
            sb.append(" ");
            start = sb.length();
            for (int i = 0; i < BYTES_PER_LINE && offset + i < data.length; i++) {
                int b = data[offset + i] & 0xFF;
                sb.append(b >= 0x20 && b <= 0x7E ? (char) b : '.');
            }
            sb.setSpan(new ForegroundColorSpan(COLOR_ASCII),
                    start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);

            sb.append('\n');
        }
        return sb;
    }

    private int getRegionColor(int offset) {
        if (offset < VECTOR_TABLE_END) return COLOR_VECTOR;
        if (offset < CODE_END) return COLOR_CODE;
        return COLOR_PADDING;
    }

    private String buildInfo(byte[] data) {
        int size = data.length;
        int pct = size * 100 / ROM_SIZE;

        // Count padding bytes at end
        int paddingCount = 0;
        for (int i = data.length - 1; i >= PADDING_START && i >= 0; i--) {
            if ((data[i] & 0xFF) == 0xFF) paddingCount++;
            else break;
        }

        // Read SP and reset vector if we have enough data
        String vectors = "";
        if (data.length >= 8) {
            long sp = readWord(data, 0);
            long reset = readWord(data, 4);
            vectors = String.format(Locale.US,
                    "\nSP initial: 0x%08X  Reset: 0x%08X", sp, reset);
        }

        return String.format(Locale.US,
                "%d / %d octets (%d%%)\n" +
                "Vecteurs: 0x0000-0x%04X  Code: 0x%04X-0x%04X  Padding: 0x%04X+%s",
                size, ROM_SIZE, pct,
                VECTOR_TABLE_END - 1, VECTOR_TABLE_END, CODE_END - 1,
                PADDING_START, vectors);
    }

    private static long readWord(byte[] data, int offset) {
        if (offset + 3 >= data.length) return 0;
        return ((long)(data[offset] & 0xFF))
             | ((long)(data[offset+1] & 0xFF) << 8)
             | ((long)(data[offset+2] & 0xFF) << 16)
             | ((long)(data[offset+3] & 0xFF) << 24);
    }

    private void scrollToOffset(int byteOffset) {
        if (romData == null) return;
        int lineIndex = byteOffset / BYTES_PER_LINE;
        // Approximate: each line is roughly the same height
        float lineHeight = hexView.getLineHeight();
        int scrollY = (int)(lineIndex * lineHeight);
        hexScroll.smoothScrollTo(0, scrollY);
    }
}
