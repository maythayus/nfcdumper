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
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.TimeZone;

public class MainActivity extends Activity {

    private static final String TAG = "NFCDumper";

    // Chemin de stockage des dumps pour l'émulation
    private static final String DUMPS_DIR = "/storage/emulated/0/NFCDumper/dumps/";

    /** Clés MIFARE Classic les plus courantes, essayées dans l'ordre pour chaque secteur. */
    private static final byte[][] COMMON_KEYS = {
        {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF}, // défaut usine
        {0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
        {(byte) 0xA0, (byte) 0xA1, (byte) 0xA2, (byte) 0xA3, (byte) 0xA4, (byte) 0xA5}, // MAD
        {(byte) 0xD3, (byte) 0xF7, (byte) 0xD3, (byte) 0xF7, (byte) 0xD3, (byte) 0xF7}, // NDEF
        {(byte) 0xB0, (byte) 0xB1, (byte) 0xB2, (byte) 0xB3, (byte) 0xB4, (byte) 0xB5},
    };

    private TextView statusText, uidText, typeText, dataText, simModeText;
    private Button simulateButton, exportButton;

    private final StringBuilder tagData = new StringBuilder();
    private ExecutorService executor;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        statusText = findViewById(R.id.statusText);
        uidText = findViewById(R.id.uidText);
        typeText = findViewById(R.id.typeText);
        dataText = findViewById(R.id.dataText);
        simModeText = findViewById(R.id.simModeText);
        simulateButton = findViewById(R.id.simulateButton);
        exportButton = findViewById(R.id.exportButton);

        executor = Executors.newSingleThreadExecutor();

        if (simulateButton != null) simulateButton.setOnClickListener(v -> simulateTagData());
        if (exportButton != null) exportButton.setOnClickListener(v -> exportData());

        NfcAdapter nfcAdapter = NfcAdapter.getDefaultAdapter(this);
        if (nfcAdapter == null) {
            statusText.setText("NFC non disponible sur cet appareil");
        } else if (!nfcAdapter.isEnabled()) {
            statusText.setText("NFC désactivé — activez-le dans les Réglages");
        } else {
            statusText.setText("Prêt — approchez un tag NFC");
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        NfcAdapter nfcAdapter = NfcAdapter.getDefaultAdapter(this);
        if (nfcAdapter == null || !nfcAdapter.isEnabled()) return;

        IntentFilter[] filters = {
            new IntentFilter(NfcAdapter.ACTION_TAG_DISCOVERED),
            new IntentFilter(NfcAdapter.ACTION_TECH_DISCOVERED),
        };
        String[][] techTypes = {{
            MifareClassic.class.getName(),
            MifareUltralight.class.getName(),
        }};

        try {
            nfcAdapter.enableForegroundDispatch(this, buildPendingIntent(), filters, techTypes);
        } catch (Exception e) {
            Log.w(TAG, "enableForegroundDispatch a échoué", e);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        NfcAdapter nfcAdapter = NfcAdapter.getDefaultAdapter(this);
        if (nfcAdapter != null) {
            try {
                nfcAdapter.disableForegroundDispatch(this);
            } catch (Exception e) {
                Log.w(TAG, "disableForegroundDispatch a échoué", e);
            }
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
        if (tag != null) {
            processTag(tag);
        }
    }

    /**
     * Lit le tag en arrière-plan (les I/O NFC bloquantes ne doivent jamais tourner sur le thread UI),
     * puis met à jour l'interface sur le thread principal.
     */
    private void processTag(Tag tag) {
        final String uid = bytesToHex(tag.getId());
        runOnUiThread(() -> {
            statusText.setText("Lecture du tag " + uid + "…");
            uidText.setText(uid);
        });

        executor.execute(() -> {
            String typeStr;
            String dataStr;

            MifareClassic mfc = MifareClassic.get(tag);
            MifareUltralight mfu = MifareUltralight.get(tag);

            if (mfc != null) {
                typeStr = "MIFARE Classic";
                dataStr = readClassic(mfc);
                // Écrire le dump dans un fichier
                try {
                    String timestamp = new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.FRANCE).format(new Date());
                    String filename = "/storage/emulated/0/NFCDumper/dumps/" + uid.replace(" ", "_") + "_" + timestamp + ".dump";
                    java.io.File dumpFile = new java.io.File(filename);
                    java.io.FileWriter writer = new java.io.FileWriter(dumpFile);
                    writer.write(dataStr);
                    writer.close();
                    Log.d(TAG, "Dump écrit : " + filename);
                } catch (Exception e) {
                    Log.e(TAG, "Erreur écriture dump", e);
                }
            } else if (mfu != null) {
                typeStr = "MIFARE Ultralight";
                dataStr = readUltralight(mfu);
            } else {
                typeStr = "Non MIFARE (UID uniquement)";
                dataStr = "Technologies : " + String.join(", ", tag.getTechList());
            }

            StringBuilder result = new StringBuilder();
            result.append("═══════════════════════════════\n");
            result.append(" TAG RÉEL\n");
            result.append("═══════════════════════════════\n");
            result.append("UID : ").append(uid).append('\n');
            result.append("Type : ").append(typeStr).append('\n');
            result.append("Données :\n").append(dataStr);

            final String resultStr = result.toString();
            final String typeFinal = typeStr;
            final String dataFinal = dataStr;

            tagData.append(resultStr).append("\n\n═══════════════════════════════\n\n");

            runOnUiThread(() -> {
                statusText.setText(resultStr);
                typeText.setText(typeFinal);
                dataText.setText(dataFinal);
                simModeText.setText("");
            });
        });
    }

    /** Stocke les données d'un tag pour émulation ultérieure */
    private void saveDump(String tagId, String dumpData) {
        File dumpsDir = new File(DUMPS_DIR);
        if (!dumpsDir.exists()) {
            dumpsDir.mkdirs();
        }

        // Générer un nom de fichier sans SimpleDateFormat (constructeur avec Locale n'existe pas)
        java.util.Date now = new java.util.Date();
        String timestamp = Long.toString(now.getTime());
        File dumpFile = new File(dumpsDir, String.format("%s_%s.dump", tagId, timestamp));
        try (FileOutputStream fos = new FileOutputStream(dumpFile)) {
            fos.write(dumpData.getBytes());
            Log.i(TAG, "Dump sauvegardé : " + dumpFile.getAbsolutePath());
        } catch (IOException e) {
            Log.w(TAG, "Erreur de sauvegarde du dump", e);
        }
    }

    /** Charge un dump pour émulation */
    public String loadDump(String tagId) {
        File dumpsDir = new File(DUMPS_DIR);
        if (!dumpsDir.exists()) return null;

        // Chercher le dernier dump pour ce tag
        File[] dumpFiles = dumpsDir.listFiles((dir, name) -> {
            String[] parts = name.split("_", 3);
            return parts.length >= 2 && parts[0].equals(tagId);
        });

        if (dumpFiles == null || dumpFiles.length == 0) return null;

        File latestDump = new File(dumpsDir, String.format("%s_%s.dump", tagId, sortFilename(dumpFiles[dumpFiles.length - 1].getName())));
        
        try (FileInputStream fis = new FileInputStream(latestDump)) {
            byte[] data = new byte[(int) latestDump.length()];
            fis.read(data);
            return new String(data);
        } catch (IOException e) {
            Log.w(TAG, "Erreur de chargement du dump", e);
            return null;
        }
    }

    private String sortFilename(String filename) {
        // Extraire la date pour trier correctement les fichiers
        int lastUnderscore = filename.lastIndexOf('_');
        if (lastUnderscore > 0) {
            String datePart = filename.substring(lastUnderscore + 1);
            SimpleDateFormat sdf = new SimpleDateFormat("yyyyMMdd_HHmmss");
            sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
            try {
                Date date = sdf.parse(datePart);
                return sdf.format(date);
            } catch (Exception e) {
                // Si échec de parsing, retourner le nom original
            }
        }
        return filename;
    }

    /** Lit un MIFARE Classic : connexion, puis authentification + lecture secteur par secteur. */
    private String readClassic(MifareClassic mfc) {
        StringBuilder sb = new StringBuilder();
        StringBuilder dumpBuilder = new StringBuilder(); // Pour construire le dump complet
        try {
            mfc.connect();
            int sectorCount = mfc.getSectorCount();
            sb.append("Secteurs : ").append(sectorCount)
              .append(", blocs : ").append(mfc.getBlockCount()).append("\n\n");

            // Stocker toutes les clés trouvées par secteur pour mfoc (Phase 3)
            byte[][] foundKeysBySector = new byte[sectorCount][];
            
            for (int sector = 0; sector < sectorCount; sector++) {
                sb.append(String.format(Locale.US, "  [SECTEUR %d] Attaque mfoc (nested A→B) :\n", sector));
                
                // PHASE 1: Essayer toutes les clés communes avec A et B (contournement si échec)
                for (byte[] key : COMMON_KEYS) {
                    boolean authA = false;
                    try {
                        if (mfc.authenticateSectorWithKeyA(sector, key)) {
                            sb.append(String.format(Locale.US, "    [PHASE 1] Clé %s : Authentification A ✓\n", bytesToHex(key)));
                            authA = true; break;
                        }
                    } catch (Exception e) {}
                    
                    try {
                        if (mfc.authenticateSectorWithKeyB(sector, key)) {
                            sb.append(String.format(Locale.US, "    [PHASE 1] Clé %s : Authentification B ✓\n", bytesToHex(key)));
                            authA = true; break;
                        }
                    } catch (Exception e) {}
                }
                
                // PHASE 2: Attaque nested complète avec chaque clé trouvée
                if (authA) {
                    // Tenter l'enchaînement A puis B (nested A→B) avec cette clé
                    try {
                        if (mfc.authenticateSectorWithKeyA(sector, usedKey)) {
                            sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Authentification A ✓, tentative B...\n", bytesToHex(usedKey)));
                            // nested A→B : après authentification A, essayer B
                            try {
                                if (mfc.authenticateSectorWithKeyB(sector, usedKey)) {
                                    sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Authentification A→B ✓ (nested) - Clés communes suffisent\n", bytesToHex(usedKey)));
                                    foundKeysBySector[sector] = usedKey;
                                } else {
                                    sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Authentification A✓, B✗ (nested échoué)\n", bytesToHex(usedKey)));
                                    foundKeysBySector[sector] = usedKey;
                                }
                            } catch (Exception e) {
                                sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Erreur authentification A→B\n", bytesToHex(usedKey)));
                                foundKeysBySector[sector] = usedKey;
                            }
                        } else {
                            // Authentification A échouée — essayer B seule (nested B-only)
                            sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Authentification A✗, tentative B...\n", bytesToHex(usedKey)));
                            try {
                                if (mfc.authenticateSectorWithKeyB(sector, usedKey)) {
                                    sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Authentification B seule ✓ (nested B)\n", bytesToHex(usedKey)));
                                    foundKeysBySector[sector] = usedKey;
                                } else {
                                    sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Authentification B✗\n", bytesToHex(usedKey)));
                                    foundKeysBySector[sector] = usedKey;
                                }
                            } catch (Exception e) {
                                sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Erreur authentification B seule\n", bytesToHex(usedKey)));
                                foundKeysBySector[sector] = usedKey;
                            }
                        }
                    } catch (Exception e) {
                        sb.append(String.format(Locale.US, "    [PHASE 2] Clé %s : Erreur authentification globale\n", bytesToHex(usedKey)));
                        foundKeysBySector[sector] = usedKey;
                    }
                } else {
                    // PHASE 2b: Tentative avec clés communes sur A et B séparément (contournement)
                    for (byte[] key : COMMON_KEYS) {
                        try {
                            if (mfc.authenticateSectorWithKeyA(sector, key)) {
                                sb.append(String.format(Locale.US, "    [PHASE 2b] Clé %s : Authentification A ✓ (contournement)\n", bytesToHex(key)));
                                authA = true; break;
                            }
                        } catch (Exception e) {}
                        
                        try {
                            if (mfc.authenticateSectorWithKeyB(sector, key)) {
                                sb.append(String.format(Locale.US, "    [PHASE 2b] Clé %s : Authentification B ✓ (contournement)\n", bytesToHex(key)));
                                authA = true; break;
                            }
                        } catch (Exception e) {}
                    }
                }
                
                // PHASE 3: Attaque nested avec les clés trouvées dans les secteurs précédents (mfoc)
                if (foundKeysBySector[sector] != null) {
                    sb.append(String.format(Locale.US, "    [PHASE 3] mfoc avec clé %s :\n", bytesToHex(foundKeysBySector[sector])));
                    
                    // Tenter l'authentification imbriquée complète avec cette clé
                    try {
                        if (mfc.authenticateSectorWithKeyA(sector, foundKeysBySector[sector])) {
                            sb.append(String.format(Locale.US, "      ✓ Authentification A validée\n"));
                        } else {
                            sb.append(String.format(Locale.US, "      ✗ Authentification A échouée\n"));
                        }
                    } catch (Exception e) {
                        sb.append(String.format(Locale.US, "      ✗ Erreur authentification A\n"));
                    }
                }
                
                // Lecture directe des blocs sans authentification préalable (contournement)
                int first = mfc.sectorToBlock(sector);
                int count = mfc.getBlockCountInSector(sector);
                for (int b = first; b < first + count; b++) {
                    try {
                        byte[] block = mfc.readBlock(b);
                        String hex = bytesToHex(block);
                        sb.append(String.format(Locale.US, "      Bloc %d : %s\n", b, hex));

                        // Ajouter au dump
                        dumpBuilder.append(String.format(Locale.US, "%02X ", sector));
                        for (byte blk : block) {
                            dumpBuilder.append(String.format(Locale.US, "%02X ", blk));
                        }
                    } catch (Exception e) {
                        sb.append(String.format(Locale.US, "      ✗ Bloc %d échoué (toléré)\n", b));
                        dumpBuilder.append("XX ");
                    }
                }
                
                // Sauvegarder le dump si succès
                if (authA) {
                    String tagId = "MFC_" + sectorCount + "_sect";
                    saveDump(tagId, dumpBuilder.toString());
                }
            }

            sb.append("\n═══════════════════════════════\n");
            sb.append(" DUMPS sauvegardés dans : ").append(DUMPS_DIR).append("\n");
            sb.append("═══════════════════════════════\n");
        } catch (Exception e) {
            Log.e(TAG, "Erreur lecture Classic", e);
            sb.append("Erreur : ").append(e.getMessage());
        } finally {
            try { mfc.close(); } catch (Exception ignore) {}
        }
        return sb.toString();
    }

    /** Lit un MIFARE Ultralight : 4 pages à la fois. */
    private String readUltralight(MifareUltralight mfu) {
        StringBuilder sb = new StringBuilder();
        try {
            mfu.connect();
            // MF0ICU1 = 16 pages ; on lit par paquets de 4 pages (readPages renvoie 16 octets).
            for (int page = 0; page < 16; page += 4) {
                try {
                    byte[] data = mfu.readPages(page);
                    for (int i = 0; i < 4 && (i * 4) < data.length; i++) {
                        byte[] one = new byte[4];
                        System.arraycopy(data, i * 4, one, 0, 4);
                        sb.append(String.format(Locale.US, "Page %d : %s\n",
                            page + i, bytesToHex(one)));
                    }
                } catch (Exception e) {
                    sb.append(String.format(Locale.US, "Page %d : [LECTURE ÉCHOUÉE]\n", page));
                    break; // plus de pages lisibles
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Erreur lecture Ultralight", e);
            sb.append("Erreur : ").append(e.getMessage());
        } finally {
            try { mfu.close(); } catch (Exception ignore) {}
        }
        return sb.toString();
    }

    private void simulateTagData() {
        NfcReader.SimulatedTagData classic = NfcReader.generateSimulatedClassicTag();
        NfcReader.SimulatedTagData ultralight = NfcReader.generateSimulatedUltralightTag();

        StringBuilder sim = new StringBuilder();
        sim.append("═══════════════════════════════\n");
        sim.append(" MODE SIMULATION\n");
        sim.append("═══════════════════════════════\n");
        sim.append("UID : ").append(bytesToHex(classic.getUid())).append('\n');
        sim.append("Type : MIFARE Classic 1K (simulé)\n");
        sim.append("Block 0 : ").append(bytesToHex(classic.getBlock0())).append("\n\n");

        byte[][] data = classic.getData();
        for (int i = 0; i < data.length; i++) {
            sim.append(String.format(Locale.US, "Secteur %d : %s\n", i, bytesToHex(data[i])));
        }

        sim.append("\n───────────────────────────────\n");
        sim.append("UID : ").append(bytesToHex(ultralight.getUid())).append('\n');
        sim.append("Type : MIFARE Ultralight (simulé)\n");
        sim.append("Page 0 : ").append(bytesToHex(ultralight.getData()[0])).append('\n');

        String simResult = sim.toString();
        statusText.setText(simResult);
        uidText.setText(bytesToHex(classic.getUid()));
        typeText.setText("MIFARE Classic (simulé)");
        dataText.setText("Voir le dump ci-dessus");
        simModeText.setText("✓ Mode simulation actif");

        tagData.append(simResult).append("\n\n═══════════════════════════════\n\n");
    }

    private void exportData() {
        if (tagData.length() == 0) {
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
            out.write(tagData.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            Toast.makeText(this, "Exporté : " + filename, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Log.e(TAG, "Erreur export", e);
            Toast.makeText(this, "Erreur export : " + e.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    private PendingIntent buildPendingIntent() {
        Intent intent = new Intent(this, getClass())
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP);
        int flags = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            ? PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE
            : PendingIntent.FLAG_UPDATE_CURRENT;
        return PendingIntent.getActivity(this, 0, intent, flags);
    }

    private String bytesToHex(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format(Locale.US, "%02X ", b));
        return sb.toString().trim();
    }
}
