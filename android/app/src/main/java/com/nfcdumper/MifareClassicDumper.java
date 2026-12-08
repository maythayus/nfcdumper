package com.nfcdumper;

import android.nfc.Tag;
import android.nfc.tech.MifareClassic;
import android.nfc.tech.NfcA;
import android.util.Log;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * API réutilisable de dump MIFARE Classic par <b>attaque dictionnaire</b>, via l'API matérielle
 * Android {@link MifareClassic} (le contrôleur NFC réalise Crypto-1 ; l'app fournit juste les clés).
 *
 * <p><b>Limite matérielle</b> : Android n'expose pas les primitives bas-niveau (nonces) ; donc
 * <b>pas</b> d'attaque nested/hardnested possible. Une clé absente du dictionnaire n'est pas
 * récupérable sur téléphone → il faut un Proxmark3. Les blocs lisibles avec une clé trouvée sont
 * néanmoins dumpés (sur une carte Hexact, la clé A « HEXACT » suffit à lire toutes les données).
 */
public final class MifareClassicDumper {

    private static final String TAG = "MifareClassicDumper";

    /** Callback de progression (appelé sur le thread appelant, pas le thread UI). */
    public interface Progress {
        void onSector(int sector, int totalSectors, String message);
    }

    private MifareClassicDumper() {}

    public static DumpResult dump(MifareClassic mfc, KeyDictionary dict, Progress progress) throws IOException {
        Tag tag = mfc.getTag();
        byte[] uid = tag.getId();
        short sak = readSak(tag);

        mfc.connect();
        try {
            int sectorCount = mfc.getSectorCount();
            List<byte[]> dictKeys = dict.keys();

            // Clés déjà trouvées : essayées en premier (une installation réutilise souvent les mêmes).
            Set<byte[]> preferred = new LinkedHashSet<>();

            List<SectorResult> sectors = new ArrayList<>(sectorCount);
            for (int s = 0; s < sectorCount; s++) {
                if (progress != null) {
                    progress.onSector(s, sectorCount, "Recherche de clé (dictionnaire)…");
                }
                int first = mfc.sectorToBlock(s);
                int count = mfc.getBlockCountInSector(s);

                byte[] keyA = findKey(mfc, s, true, preferred, dictKeys);
                if (keyA != null) preferred.add(keyA);
                byte[] keyB = findKey(mfc, s, false, preferred, dictKeys);
                if (keyB != null) preferred.add(keyB);

                byte[][] blocks = new byte[count][];
                for (int b = 0; b < count; b++) {
                    int blk = first + b;
                    byte[] data = null;
                    if (keyA != null && authenticate(mfc, s, keyA, true)) {
                        data = tryRead(mfc, blk);
                    }
                    if (data == null && keyB != null && authenticate(mfc, s, keyB, false)) {
                        data = tryRead(mfc, blk);
                    }
                    blocks[b] = data;
                }
                sectors.add(new SectorResult(s, first, keyA, keyB, blocks));
            }
            return new DumpResult(uid, sak, sectors);
        } finally {
            try { mfc.close(); } catch (Exception ignore) {}
        }
    }

    /** Essaie les clés préférées puis tout le dictionnaire ; renvoie la première qui authentifie. */
    private static byte[] findKey(MifareClassic mfc, int sector, boolean keyA,
                                  Set<byte[]> preferred, List<byte[]> dict) {
        for (byte[] k : preferred) {
            if (authenticate(mfc, sector, k, keyA)) return k;
        }
        for (byte[] k : dict) {
            if (authenticate(mfc, sector, k, keyA)) return k;
        }
        return null;
    }

    /** Authentifie un secteur ; reconnecte si le tag a réinitialisé la session. */
    private static boolean authenticate(MifareClassic mfc, int sector, byte[] key, boolean keyA) {
        try {
            return keyA ? mfc.authenticateSectorWithKeyA(sector, key)
                        : mfc.authenticateSectorWithKeyB(sector, key);
        } catch (IOException e) {
            // Certains contrôleurs coupent la session après un échec : on reconnecte et on réessaie une fois.
            try {
                if (!mfc.isConnected()) mfc.connect();
                return keyA ? mfc.authenticateSectorWithKeyA(sector, key)
                            : mfc.authenticateSectorWithKeyB(sector, key);
            } catch (Exception e2) {
                return false;
            }
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] tryRead(MifareClassic mfc, int block) {
        try {
            byte[] d = mfc.readBlock(block);
            return (d != null && d.length == DumpResult.BLOCK_SIZE) ? d : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static short readSak(Tag tag) {
        try {
            NfcA a = NfcA.get(tag);
            if (a != null) return a.getSak();
        } catch (Exception e) {
            Log.w(TAG, "SAK indisponible", e);
        }
        return 0;
    }
}
