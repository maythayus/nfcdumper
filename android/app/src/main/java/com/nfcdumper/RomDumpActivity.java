package com.nfcdumper;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.util.Locale;

/**
 * UI for the S3NRN82 ROM dump process.
 *
 * Shows real-time progress as the native binary reads the 8KB bootloader ROM
 * in 2-word (8-byte) chunks via the I2C side-channel exploit.
 */
public class RomDumpActivity extends Activity implements RomDumper.Callback {

    private static final int TOTAL_READS = 1024;

    private TextView statusText, progressText, statsText, logText;
    private ProgressBar progressBar;
    private ScrollView logScroll;
    private Button startButton, verifyButton, resetButton;
    private final Handler ui = new Handler(Looper.getMainLooper());

    private RomDumper dumper;
    private final StringBuilder logBuf = new StringBuilder();
    private int failCount;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_romdump);

        statusText   = findViewById(R.id.rdStatusText);
        progressText = findViewById(R.id.rdProgressText);
        statsText    = findViewById(R.id.rdStatsText);
        logText      = findViewById(R.id.rdLogText);
        progressBar  = findViewById(R.id.rdProgressBar);
        logScroll    = findViewById(R.id.rdLogScroll);
        startButton  = findViewById(R.id.rdStartButton);
        verifyButton = findViewById(R.id.rdVerifyButton);
        resetButton  = findViewById(R.id.rdResetButton);

        progressBar.setMax(TOTAL_READS);

        dumper = new RomDumper(this, this);

        startButton.setOnClickListener(v -> {
            if (dumper.isRunning()) {
                dumper.stop();
                setStartButton(false);
            } else {
                failCount = 0;
                logBuf.setLength(0);
                logText.setText("");
                dumper.start();
                setStartButton(true);
            }
        });

        verifyButton.setOnClickListener(v -> verifyDump());

        resetButton.setOnClickListener(v ->
            new AlertDialog.Builder(this)
                .setTitle("Effacer le dump")
                .setMessage("Supprimer le fichier rom_dump.bin partiel ?\nLe prochain dump reprendra de zéro.")
                .setPositiveButton("Supprimer", (d, w) -> {
                    dumper.resetDump();
                    progressBar.setProgress(0);
                    progressText.setText("0 / " + TOTAL_READS);
                    statsText.setText("");
                    statusText.setText("Dump supprimé");
                })
                .setNegativeButton("Annuler", null)
                .show());

        // Show current progress from any existing partial dump
        int existing = dumper.getDumpedBytes();
        if (existing > 0) {
            int reads = existing / 8;
            progressBar.setProgress(reads);
            progressText.setText(reads + " / " + TOTAL_READS);
            statusText.setText("Reprise possible : " + existing + " octets déjà dumpés");
        }
    }

    @Override
    protected void onDestroy() {
        dumper.stop();
        super.onDestroy();
    }

    private void setStartButton(boolean running) {
        startButton.setText(running ? "Arrêter" : "Démarrer le dump");
        verifyButton.setEnabled(!running);
        resetButton.setEnabled(!running);
    }

    // --- RomDumper.Callback (called from worker thread) ---

    @Override
    public void onProgress(int readsDone, int totalReads, int address,
                           long word0, long word1, String stats) {
        ui.post(() -> {
            progressBar.setProgress(readsDone);
            progressText.setText(readsDone + " / " + totalReads);
            statsText.setText(stats);
            statusText.setText(String.format(Locale.US,
                    "[%d] 0x%04X: %08X %08X", readsDone, address, word0, word1));
        });
    }

    @Override
    public void onReadFailed(int address) {
        failCount++;
        ui.post(() -> {
            appendLog(String.format(Locale.US, "ECHEC @ 0x%04X (total: %d)", address, failCount));
            statusText.setText(String.format(Locale.US,
                    "Échec lecture 0x%04X (%d erreurs)", address, failCount));
        });
    }

    @Override
    public void onComplete(String dumpFilePath) {
        ui.post(() -> {
            setStartButton(false);
            statusText.setText("Dump terminé : " + dumpFilePath);
            appendLog("=== DUMP COMPLET ===");
            if (failCount > 0) {
                appendLog(failCount + " adresse(s) en echec - relancer pour reessayer");
            }
        });
    }

    @Override
    public void onError(String message) {
        ui.post(() -> {
            setStartButton(false);
            statusText.setText("Erreur : " + message);
            appendLog("ERREUR: " + message);
        });
    }

    @Override
    public void onLog(String line) {
        ui.post(() -> appendLog(line));
    }

    private void appendLog(String line) {
        logBuf.append(line).append('\n');
        // Keep log buffer bounded
        if (logBuf.length() > 32000) {
            logBuf.delete(0, logBuf.length() - 24000);
        }
        logText.setText(logBuf);
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    private void verifyDump() {
        statusText.setText("Récupération du dump...");
        new Thread(() -> {
            File local = dumper.pullDump();
            if (local == null) {
                ui.post(() -> statusText.setText("Pas de dump à vérifier"));
                return;
            }
            RomDumper.VerifyResult result = RomDumper.verifyDump(
                    this, local, "a10_bootloader.bin");
            ui.post(() -> {
                statusText.setText(result.message);
                appendLog("Vérification : " + result.message);
            });
        }).start();
    }
}
