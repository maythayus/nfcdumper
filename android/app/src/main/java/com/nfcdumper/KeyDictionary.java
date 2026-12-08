package com.nfcdumper;

import android.content.Context;
import android.util.Log;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Dictionnaire de clés MIFARE Classic (6 octets) utilisé pour l'attaque par dictionnaire.
 *
 * <p>Charge {@code assets/mfc_default_keys.dic} (une clé hex de 12 caractères par ligne,
 * {@code #} = commentaire). Si l'asset est absent, retombe sur une petite liste codée en dur.
 *
 * <p>C'est la SEULE attaque possible depuis un téléphone Android : l'API {@link android.nfc.tech.MifareClassic}
 * n'expose pas les primitives bas-niveau (nonces) nécessaires à une attaque nested/hardnested.
 * Pour les clés absentes du dictionnaire, il faut un Proxmark3.
 */
public final class KeyDictionary {

    private static final String TAG = "KeyDictionary";
    private static final String ASSET = "mfc_default_keys.dic";

    /** Repli minimal si l'asset ne charge pas. */
    private static final String[] FALLBACK = {
        "FFFFFFFFFFFF", "000000000000", "A0A1A2A3A4A5", "D3F7D3F7D3F7",
        "A0B0C0D0E0F0", "B0B1B2B3B4B5", "4D3A99C351DD", "1A982C7E459A",
        "AABBCCDDEEFF", "714C5C886E97", "587EE5F9350F", "A0478CC39091",
        "484558414354", // "HEXACT"
    };

    private final List<byte[]> keys;

    private KeyDictionary(List<byte[]> keys) {
        this.keys = keys;
    }

    /** Clés dédupliquées, dans l'ordre de chargement. */
    public List<byte[]> keys() {
        return keys;
    }

    public int size() {
        return keys.size();
    }

    /** Charge le dictionnaire depuis les assets, avec repli codé en dur. */
    public static KeyDictionary load(Context context) {
        Set<String> seen = new LinkedHashSet<>();
        List<byte[]> out = new ArrayList<>();
        int fromAsset = 0;

        try (InputStream is = context.getAssets().open(ASSET);
             BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.US_ASCII))) {
            String line;
            while ((line = br.readLine()) != null) {
                byte[] k = parseKey(line);
                if (k != null && seen.add(toHex(k))) {
                    out.add(k);
                    fromAsset++;
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Asset " + ASSET + " illisible, repli codé en dur", e);
        }

        if (out.isEmpty()) {
            for (String s : FALLBACK) {
                byte[] k = parseKey(s);
                if (k != null && seen.add(toHex(k))) out.add(k);
            }
            Log.w(TAG, "Dictionnaire de repli: " + out.size() + " clés");
        } else {
            Log.i(TAG, "Dictionnaire chargé: " + fromAsset + " clés depuis " + ASSET);
        }
        return new KeyDictionary(out);
    }

    /** Parse une ligne "12 hex" → 6 octets, ou null (commentaire / ligne invalide). */
    static byte[] parseKey(String line) {
        if (line == null) return null;
        String s = line.trim();
        int hash = s.indexOf('#');
        if (hash >= 0) s = s.substring(0, hash).trim();
        if (s.length() != 12) return null;
        byte[] k = new byte[6];
        for (int i = 0; i < 6; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16);
            int lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            k[i] = (byte) ((hi << 4) | lo);
        }
        return k;
    }

    static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }
}
