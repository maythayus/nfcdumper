package com.nfcdumper;

import android.app.Activity;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Card emulation UI. Loads a default MIFARE Classic 1K card image,
 * starts the NCI controller, and displays the communication log.
 */
public class EmulatorActivity extends Activity implements NciController.Callback {

    private TextView statusText, detailText, logText;
    private ScrollView logScroll;
    private Button startButton;
    private final Handler uiHandler = new Handler(Looper.getMainLooper());

    private NciController nci;
    private boolean emulating;
    private final StringBuilder logBuf = new StringBuilder();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_emulator);

        statusText  = findViewById(R.id.emuStatusText);
        detailText  = findViewById(R.id.emuDetailText);
        logText     = findViewById(R.id.emuLogText);
        logScroll   = findViewById(R.id.logScrollView);
        startButton = findViewById(R.id.emuStartButton);

        startButton.setOnClickListener(v -> {
            if (emulating) stopEmulation();
            else           startEmulation();
        });

        if (getIntent().getBooleanExtra("autostart", false)) {
            startButton.postDelayed(this::startEmulation, 500);
        }
    }

    @Override
    protected void onDestroy() {
        stopEmulation();
        super.onDestroy();
    }

    private void startEmulation() {
        byte[][] blocks = loadDumpFromFile();
        if (blocks == null) {
            appendLog("[ERROR] No dump file found. Push .eml to /sdcard/emulate.eml");
            detailText.setText("Push dump: adb push dump.eml /sdcard/emulate.eml");
            return;
        }

        byte[] uid = new byte[4];
        System.arraycopy(blocks[0], 0, uid, 0, 4);
        int atqa = ((blocks[0][7] & 0xFF) << 8) | (blocks[0][6] & 0xFF);
        if (atqa == 0) atqa = 0x0004;
        byte sak = (byte)(blocks[0][5] & 0x7F);
        if (sak == 0) sak = 0x08;

        byte[][] keyA = new byte[16][6];
        byte[][] keyB = new byte[16][6];
        for (int s = 0; s < 16; s++) {
            int trailer = s * 4 + 3;
            System.arraycopy(blocks[trailer], 0, keyA[s], 0, 6);
            System.arraycopy(blocks[trailer], 10, keyB[s], 0, 6);
        }

        String uidHex = String.format("%02X%02X%02X%02X", uid[0] & 0xFF, uid[1] & 0xFF, uid[2] & 0xFF, uid[3] & 0xFF);
        appendLog("[INFO] Loaded dump UID=" + uidHex + " ATQA=" + String.format("%04X", atqa) + " SAK=" + String.format("%02X", sak));

        MifareEmulator emu = new MifareEmulator(uid, atqa, sak, keyA, keyB, blocks);
        nci = new NciController(this, emu, this);
        nci.start();

        emulating = true;
        startButton.setText("Stop Emulation");
        startButton.setBackgroundColor(0xFFC62828);
    }

    private byte[][] loadDumpFromFile() {
        File emlFile = new File("/sdcard/emulate.eml");
        if (!emlFile.exists() || !emlFile.canRead()) {
            emlFile = new File(Environment.getExternalStorageDirectory(), "emulate.eml");
        }
        if (!emlFile.exists() || !emlFile.canRead()) {
            emlFile = new File(getFilesDir(), "emulate.eml");
        }
        if (!emlFile.exists() || !emlFile.canRead()) {
            emlFile = new File("/data/local/tmp/emulate.eml");
        }
        if (!emlFile.exists() || !emlFile.canRead()) return null;

        try (BufferedReader br = new BufferedReader(new FileReader(emlFile))) {
            List<String> lines = new ArrayList<>();
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.length() == 32 && line.matches("[0-9A-Fa-f]+")) {
                    lines.add(line);
                }
            }
            if (lines.size() != 64) return null;

            byte[][] blocks = new byte[64][16];
            for (int i = 0; i < 64; i++) {
                String hex = lines.get(i);
                for (int j = 0; j < 16; j++) {
                    blocks[i][j] = (byte) Integer.parseInt(hex.substring(j * 2, j * 2 + 2), 16);
                }
            }
            return blocks;
        } catch (IOException e) {
            return null;
        }
    }

    private void stopEmulation() {
        if (nci != null) {
            nci.stop();
            nci = null;
        }
        emulating = false;
        startButton.setText("Start Emulation");
        startButton.setBackgroundColor(0xFF1B5E20);
    }

    @Override
    public void onStateChange(String state) {
        uiHandler.post(() -> {
            statusText.setText(state);
            appendLog("[STATE] " + state);
        });
    }

    @Override
    public void onError(String error) {
        uiHandler.post(() -> {
            statusText.setText("Error");
            detailText.setText(error);
            appendLog("[ERROR] " + error);
        });
    }

    @Override
    public void onDataExchange(String direction, byte[] data, int len) {
        StringBuilder hex = new StringBuilder();
        for (int i = 0; i < len && i < data.length; i++)
            hex.append(String.format("%02X ", data[i] & 0xFF));
        String msg = "[" + direction + "] " + hex.toString().trim();
        uiHandler.post(() -> appendLog(msg));
    }

    private void appendLog(String line) {
        logBuf.append(line).append('\n');
        if (logBuf.length() > 8000)
            logBuf.delete(0, logBuf.length() - 6000);
        logText.setText(logBuf);
        logScroll.post(() -> logScroll.fullScroll(ScrollView.FOCUS_DOWN));
    }
}
