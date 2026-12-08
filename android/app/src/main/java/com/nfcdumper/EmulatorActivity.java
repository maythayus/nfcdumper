package com.nfcdumper;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;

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
    }

    @Override
    protected void onDestroy() {
        stopEmulation();
        super.onDestroy();
    }

    private void startEmulation() {
        byte[] uid = {(byte) 0xDE, (byte) 0xAD, (byte) 0xBE, (byte) 0xEF};
        int atqa = 0x0004;
        byte sak = 0x08;

        byte[][] keyA = new byte[16][6];
        byte[][] keyB = new byte[16][6];
        for (int s = 0; s < 16; s++) {
            for (int i = 0; i < 6; i++) { keyA[s][i] = (byte) 0xFF; keyB[s][i] = (byte) 0xFF; }
        }

        byte[][] blocks = new byte[64][16];
        blocks[0][0] = uid[0]; blocks[0][1] = uid[1];
        blocks[0][2] = uid[2]; blocks[0][3] = uid[3];
        blocks[0][4] = (byte)(uid[0] ^ uid[1] ^ uid[2] ^ uid[3]);
        blocks[0][5] = (byte) 0x08;
        blocks[0][6] = 0x04; blocks[0][7] = 0x00;

        for (int s = 0; s < 16; s++) {
            int trailer = s * 4 + 3;
            System.arraycopy(keyA[s], 0, blocks[trailer], 0, 6);
            blocks[trailer][6] = (byte) 0xFF;
            blocks[trailer][7] = 0x07;
            blocks[trailer][8] = (byte) 0x80;
            blocks[trailer][9] = 0x69;
            System.arraycopy(keyB[s], 0, blocks[trailer], 10, 6);
        }

        MifareEmulator emu = new MifareEmulator(uid, atqa, sak, keyA, keyB, blocks);
        nci = new NciController(this, emu, this);
        nci.start();

        emulating = true;
        startButton.setText("Stop Emulation");
        startButton.setBackgroundColor(0xFFC62828);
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
