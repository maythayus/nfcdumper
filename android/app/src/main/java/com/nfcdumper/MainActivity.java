package com.nfcdumper;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.IntentFilter;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.MifareClassic;
import android.nfc.tech.MifareUltralight;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Lecteur / dumper MIFARE Classic & Ultralight.
 *
 * <p>Pour une MIFARE Classic, lance une <b>attaque dictionnaire</b> ({@link MifareClassicDumper}
 * + {@link KeyDictionary}) : le contrôleur NFC fait Crypto-1 en matériel, l'app fournit les clés.
 * Une clé absente du dictionnaire n'est pas récupérable sur téléphone (nested/hardnested
 * impossibles via l'API Android) → voir le Proxmark3 pour ces clés.
 */
public class MainActivity extends Activity {

    private static final String TAG = "NFCDumper";

    private TextView statusText, uidText, typeText, dataText, simModeText, outputText;
    private Button exportButton, clearButton;

    private ExecutorService executor;
    private KeyDictionary dictionary;

    /** Dernier dump (pour export). */
    private volatile DumpResult lastDump;
    private final StringBuilder sessionLog = new StringBuilder();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        statusText = findViewById(R.id.statusText);
        uidText = findViewById(R.id.uidText);
        typeText = findViewById(R.id.typeText);
        dataText = findViewById(R.id.dataText);
        simModeText = findViewById(R.id.simModeText);
        outputText = findViewById(R.id.tvOutput);
        exportButton = findViewById(R.id.exportButton);

        // Boutons de démo crypto obsolètes : masqués (le vrai Crypto-1 sert à l'analyse hors-ligne).
        hide(R.id.cryptoRawButton);
        hide(R.id.cryptoSampleButton);
        hide(R.id.cryptoStepButton);

        findViewById(R.id.simulateButton).setOnClickListener(v ->
            startActivity(new Intent(this, EmulatorActivity.class)));

        findViewById(R.id.romDumpButton).setOnClickListener(v ->
            startActivity(new Intent(this, RomDumpActivity.class)));

        findViewById(R.id.romViewButton).setOnClickListener(v ->
            startActivity(new Intent(this, RomViewActivity.class)));

        findViewById(R.id.analysisButton).setOnClickListener(v ->
            startActivity(new Intent(this, AnalysisActivity.class)));

        clearButton = findViewById(R.id.scanButton);
        if (clearButton != null) {
            clearButton.setText("Effacer");
            clearButton.setOnClickListener(v -> clearOutput());
        }
        if (exportButton != null) exportButton.setOnClickListener(v -> exportData());

        executor = Executors.newSingleThreadExecutor();

        // Chargement du dictionnaire en arrière-plan.
        executor.execute(() -> {
            dictionary = KeyDictionary.load(this);
            runOnUiThread(() -> setStatus("Prêt — approchez un badge NFC  ("
                    + dictionary.size() + " clés au dictionnaire)"));
        });

        NfcAdapter nfc = NfcAdapter.getDefaultAdapter(this);
        if (nfc == null) setStatus("NFC non disponible sur cet appareil");
        else if (!nfc.isEnabled()) setStatus("NFC désactivé — activez-le dans les Réglages");
        else setStatus("Initialisation du dictionnaire…");
    }

    private void hide(int id) {
        View v = findViewById(id);
        if (v != null) v.setVisibility(View.GONE);
    }

    @Override
    protected void onResume() {
        super.onResume();
        NfcAdapter nfc = NfcAdapter.getDefaultAdapter(this);
        if (nfc == null || !nfc.isEnabled()) return;
        IntentFilter[] filters = {
            new IntentFilter(NfcAdapter.ACTION_TECH_DISCOVERED),
            new IntentFilter(NfcAdapter.ACTION_TAG_DISCOVERED),
        };
        String[][] tech = {{ MifareClassic.class.getName(), MifareUltralight.class.getName() }};
        try {
            nfc.enableForegroundDispatch(this, buildPendingIntent(), filters, tech);
        } catch (Exception e) {
            Log.w(TAG, "enableForegroundDispatch", e);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        NfcAdapter nfc = NfcAdapter.getDefaultAdapter(this);
        if (nfc != null) {
            try { nfc.disableForegroundDispatch(this); } catch (Exception ignore) {}
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (executor != null) executor.shutdownNow();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent == null) return;
        Tag tag;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            tag = intent.getParcelableExtra(NfcAdapter.EXTRA_TAG, Tag.class);
        } else {
            tag = intent.getParcelableExtra(NfcAdapter.EXTRA_TAG);
        }
        if (tag != null) processTag(tag);
    }

    private void processTag(Tag tag) {
        final String uid = KeyDictionary.toHex(tag.getId());
        runOnUiThread(() -> {
            setStatus("Lecture du tag " + uid + "…");
            if (uidText != null) uidText.setText(uid);
            if (simModeText != null) simModeText.setText("");
        });

        executor.execute(() -> {
            if (dictionary == null) dictionary = KeyDictionary.load(this);

            MifareClassic mfc = MifareClassic.get(tag);
            MifareUltralight mfu = MifareUltralight.get(tag);

            if (mfc != null) {
                dumpClassic(mfc, uid);
            } else if (mfu != null) {
                final String txt = readUltralight(mfu);
                show("MIFARE Ultralight", uid, txt);
            } else {
                show("Non MIFARE (UID uniquement)", uid,
                        "Technologies : " + String.join(", ", tag.getTechList()));
            }
        });
    }

    private void dumpClassic(MifareClassic mfc, String uid) {
        try {
            DumpResult result = MifareClassicDumper.dump(mfc, dictionary, (sector, total, msg) ->
                runOnUiThread(() -> setStatus(String.format(Locale.US,
                        "Tag %s — secteur %d/%d : %s", uid, sector + 1, total, msg))));

            lastDump = result;
            String body = result.toText();
            int keyed = result.sectorsFullyKeyed();
            int total = result.sectors.size();
            StringBuilder head = new StringBuilder();
            head.append("═══════════════════════════════\n MIFARE CLASSIC\n═══════════════════════════════\n");
            head.append(body);
            if (keyed < total) {
                head.append("\n⚠ ").append(total - keyed)
                    .append(" secteur(s) sans clé complète (clé absente du dictionnaire).\n")
                    .append("  Android ne peut pas faire nested/hardnested → utiliser le Proxmark3 pour ces clés.\n");
            }

            File bin = saveDump(uid, result);
            if (bin != null) head.append("\nDump binaire : ").append(bin.getAbsolutePath()).append('\n');

            show("MIFARE Classic", uid, head.toString());
        } catch (Exception e) {
            Log.e(TAG, "dumpClassic", e);
            show("MIFARE Classic", uid, "Erreur : " + e.getMessage());
        }
    }

    /** Sauvegarde le dump binaire dans le dossier privé de l'app (pas de permission requise). */
    private File saveDump(String uid, DumpResult result) {
        try {
            File dir = new File(getExternalFilesDir(null), "dumps");
            if (!dir.exists() && !dir.mkdirs()) {
                Log.w(TAG, "mkdirs échoué: " + dir);
            }
            File bin = new File(dir, "hf-mf-" + uid.replace(" ", "") + "-dump.bin");
            try (FileOutputStream fos = new FileOutputStream(bin)) {
                fos.write(result.toBin());
            }
            return bin;
        } catch (Exception e) {
            Log.w(TAG, "Sauvegarde dump échouée", e);
            return null;
        }
    }

    private String readUltralight(MifareUltralight mfu) {
        StringBuilder sb = new StringBuilder();
        try {
            mfu.connect();
            for (int page = 0; page < 16; page += 4) {
                try {
                    byte[] data = mfu.readPages(page);
                    for (int i = 0; i < 4 && (i * 4) < data.length; i++) {
                        byte[] one = new byte[4];
                        System.arraycopy(data, i * 4, one, 0, 4);
                        sb.append(String.format(Locale.US, "Page %2d : %s%n",
                                page + i, KeyDictionary.toHex(one)));
                    }
                } catch (Exception e) {
                    sb.append(String.format(Locale.US, "Page %d : [lecture échouée]%n", page));
                    break;
                }
            }
        } catch (Exception e) {
            sb.append("Erreur : ").append(e.getMessage());
        } finally {
            try { mfu.close(); } catch (Exception ignore) {}
        }
        return sb.toString();
    }

    private void show(String type, String uid, String body) {
        final String block = "UID : " + uid + "\nType : " + type + "\n\n" + body;
        sessionLog.append(block).append("\n\n═══════════════════════════════\n\n");
        runOnUiThread(() -> {
            setStatus("Terminé — " + type);
            if (uidText != null) uidText.setText(uid);
            if (typeText != null) typeText.setText(type);
            if (dataText != null) dataText.setText(body);
            if (outputText != null) outputText.setText(sessionLog.toString());
        });
    }

    private void setStatus(String s) {
        if (statusText != null) statusText.setText(s);
    }

    private void clearOutput() {
        sessionLog.setLength(0);
        lastDump = null;
        if (dataText != null) dataText.setText("");
        if (outputText != null) outputText.setText("");
        if (uidText != null) uidText.setText("");
        if (typeText != null) typeText.setText("");
        setStatus("Effacé — approchez un badge NFC");
    }

    private void exportData() {
        if (sessionLog.length() == 0) {
            Toast.makeText(this, "Aucune donnée à exporter", Toast.LENGTH_SHORT).show();
            return;
        }
        String timestamp = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.FRANCE).format(new Date());
        String filename = "nfc_dump_" + timestamp + ".txt";

        android.content.ContentResolver resolver = getContentResolver();
        android.content.ContentValues values = new android.content.ContentValues();
        values.put(android.provider.MediaStore.MediaColumns.DISPLAY_NAME, filename);
        values.put(android.provider.MediaStore.MediaColumns.MIME_TYPE, "text/plain");

        android.net.Uri uri = resolver.insert(
                android.provider.MediaStore.Files.getContentUri("external"), values);
        if (uri == null) {
            Toast.makeText(this, "Export impossible", Toast.LENGTH_SHORT).show();
            return;
        }
        try (java.io.OutputStream out = resolver.openOutputStream(uri)) {
            if (out == null) {
                Toast.makeText(this, "Export impossible", Toast.LENGTH_SHORT).show();
                return;
            }
            out.write(sessionLog.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            Toast.makeText(this, "Exporté : " + filename, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Log.e(TAG, "export", e);
            Toast.makeText(this, "Erreur export : " + e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private PendingIntent buildPendingIntent() {
        Intent intent = new Intent(this, getClass()).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        int flags = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
                ? PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE
                : PendingIntent.FLAG_UPDATE_CURRENT;
        return PendingIntent.getActivity(this, 0, intent, flags);
    }
}
