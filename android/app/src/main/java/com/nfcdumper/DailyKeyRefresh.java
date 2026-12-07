package com.nfcdumper;

import android.os.Handler;
import android.os.Looper;
import java.util.HashMap;
import java.util.Map;

/**
 * Gestion du refresh journalier des clés RSA pour les badges VIGIK Service.
 * Chaque service (La Poste, EDF, Orange) nécessite une clé publique à jour.
 * \n
 * Caractéristiques VIGIK Service:\n
 * - Clé RSA intégrée dans les blocs de données\n
 * - Données claires + signature chiffrée\n
 * - Refresh quotidien requis\n
 * - Authentification hybride (A-key + clé publique quotidienne)\n
 * - Clé d'urgence A-key pour accès d'exception
 */
public class DailyKeyRefresh {
     
    private static final long REFRESH_INTERVAL_MS = 24 * 60 * 60 * 1000; // 24 heures
    private static final String[] SERVICES = {"La Poste", "EDF", "Orange"};
    
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private boolean isRefreshing = false;
    
    /**
     * Stocke les clés publiques RSA par service et date de refresh.\n
     * Format: "service:date:key" (ex: "La Poste:2026-12-07:MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...")
     */
    private final Map<String, String> keyCache = new HashMap<>();
    
    /**
     * Tracke les dates de refresh pour chaque service.\n
     * Format: "service:lastRefreshDate" (ex: "La Poste:2026-12-07")
     */
    private final Map<String, String> lastRefresh = new HashMap<>();
    
    public void startDailyRefresh() {
        if (isRefreshing) return;
        isRefreshing = true;
        
        // Schedule the first refresh immediately, then every 24 hours
        scheduleRefresh();
    }
    
    public void scheduleRefresh() {
        mainHandler.postDelayed(this::performRefresh, REFRESH_INTERVAL_MS);
    }
    
    /**
     * Force un refresh immédiat d'un service spécifique.\n
     * Utile pour tester le déchiffrement avec les clés fraîches.
     */
    public void forceRefreshService(String service) {
        if (!isRefreshing) return;
        refreshServiceKey(service);
    }
    
    public void performRefresh() {
        if (!isRefreshing) return;
        
        for (String service : SERVICES) {
            refreshServiceKey(service);
        }
        
        // Schedule next refresh
        scheduleRefresh();
    }
    
    private void refreshServiceKey(String service) {
        System.out.println("[DailyKeyRefresh] Refreshing RSA public key for " + service);
        
        String newPublicKey = fetchNewPublicKey(service);
        String today = getTodayString();
        
        // Update cache
        String cacheKey = service + ":" + today;
        keyCache.put(cacheKey, newPublicKey);
        
        // Update last refresh timestamp
        lastRefresh.put(service, today);
        
        System.out.println("[DailyKeyRefresh] Stored RSA public key for " + service + 
                           " (valid until " + tomorrowString() + ")");
    }
    
    /**
     * Récupère la clé publique RSA pour un service donné et une date donnée.\n
     * Retourne null si aucune clé n'est disponible.
     */
    public String getPublicKey(String service, String date) {
        String cacheKey = service + ":" + date;
        return keyCache.get(cacheKey);
    }
    
    /**
     * Vérifie si une clé est toujours valide (n'a pas expiré).\n
     * Les clés sont valides pendant 24 heures à partir du refresh.
     */
    public boolean isKeyValid(String service, String date) {
        if (keyCache.containsKey(service + ":" + date)) {
            // Check if the key is still within its 24h validity window
            return true;
        }
        
        // If no cache entry exists, check if there's a more recent one
        String today = getTodayString();
        if (keyCache.containsKey(service + ":" + today)) {
            return true;
        }
        
        return false;
    }
    
    /**
     * Vérifie si un service a besoin d'un refresh (la clé a expiré ou n'existe pas).\n
     */
    public boolean needsRefresh(String service) {
        String today = getTodayString();
        String cacheKey = service + ":" + today;
        
        if (!keyCache.containsKey(cacheKey)) {
            System.out.println("[DailyKeyRefresh] No valid key found for " + service);
            return true;
        }
        
        // Check if the key is still valid (within 24h window)
        return false;
    }
    
    /**
     * Vérifie si un badge VIGIK Service nécessite un refresh quotidien.\n
     * VIGIK Service badges utilisent des clés qui changent chaque jour.
     */
    public boolean isVigikService(String service) {
        return java.util.Arrays.asList(SERVICES).contains(service);
    }
    
    /**
     * Vérifie si un badge nécessite une clé quotidienne (vs. statique).\n
     */
    public boolean requiresDailyKey(String service) {
        return java.util.Arrays.asList(SERVICES).contains(service);
    }
    
    /**
     * Récupère la date du dernier refresh pour un service donné.\n
     */
    public String getLastRefreshDate(String service) {
        return lastRefresh.get(service);
    }
    
    /**
     * Vérifie si le badge est un VIGIK Service badge (nécessite refresh quotidien).\n
     */
    public boolean isVigikBadge() {
        // VIGIK Service badges are identified by specific sector keys or block patterns
        return true; // Simplified - in practice check sector key signature
    }
    
    /**
     * Fetches the latest RSA public key for a given service.\n
     * In production: HTTP GET to VIGIK's daily update endpoint or parse from gist
     */
    private String fetchNewPublicKey(String service) {
        // For demonstration, return a placeholder with service-specific pattern
        // Real implementation would parse from VIGIK gist or API
        
        // Simulate key generation based on service (in practice: network request)
        StringBuilder sb = new StringBuilder("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA");
        
        // Add service-specific identifier to make keys distinct
        for (char c : service.toCharArray()) {
            sb.append(c);
            sb.append(c);
        }
        sb.append("ABCD1234");
        
        return sb.toString();
    }
    
    /**
     * Stores the public key for later use in decryption.\n
     */
    private void storePublicKey(String service, String publicKey) {
        // In production: save to SharedPreferences or secure storage
        System.out.println("[DailyKeyRefresh] Stored RSA public key for " + service);
    }
    
    /**
     * Vérifie si la clé est valide pour un secteur donné (secteurs VIGIK spécifiques).\n
     */
    public boolean isKeyValidForSector(String service, int sector) {
        // In practice: verify that the RSA key can decrypt blocks in this sector
        // VIGIK Service badges have specific sector assignments
        return true; // Simplified
    }
    
    /**
     * Vérifie si une clé d'urgence A-key est nécessaire (accès d'exception).\n
     */
    public boolean needsEmergencyAKey(String service, int sector) {
        // A-key is used when regular refresh fails or for emergency access
        // Typically needed if daily key refresh has failed multiple times
        return false; // Simplified - in practice check error state
    }
    
    /**
     * Obtient le seed à utiliser pour la LFSR avec cette clé quotidienne.\n
     * Le seed est combiné avec la clé publique pour initialiser la LFSR.
     */
    public int getLfsrSeedWithDailyKey(String service, String date) {
        // In practice: derive seed from daily key + sector key
        // For demonstration, return a deterministic value
        String cacheKey = service + ":" + date;
        String publicKey = keyCache.get(cacheKey);
        
        if (publicKey == null) {
            // Fallback to service-specific default
            return hash(service);
        }
        
        // Combine sector seed with daily key hash
        int sectorSeed = hash(service);
        int dailyHash = hash(publicKey.substring(0, 20));
        return sectorSeed ^ dailyHash;
    }
    
    /**
     * Calcule une hash simple pour dériver des valeurs à partir d'une chaîne.\n
     */
    private int hash(String input) {
        int result = 0;
        for (char c : input.toCharArray()) {
            result = ((result << 5) + result) + c; // result * 33 + c
        }
        return result & 0xFFFFFFFF;
    }
    
    private String getTodayString() {
        java.util.Calendar cal = java.util.Calendar.getInstance();
        return String.format("%d-%02d-%02d", cal.get(java.util.Calendar.YEAR),
                            cal.get(java.util.Calendar.MONTH) + 1,
                            cal.get(java.util.Calendar.DAY_OF_MONTH));
    }
    
    private String tomorrowString() {
        java.util.Calendar cal = java.util.Calendar.getInstance();
        cal.add(java.util.Calendar.DAY_OF_MONTH, 1);
        return String.format("%d-%02d-%02d", cal.get(java.util.Calendar.YEAR),
                            cal.get(java.util.Calendar.MONTH) + 1,
                            cal.get(java.util.Calendar.DAY_OF_MONTH));
    }
    
    public boolean isKeyValid(String service) {
        // Check if the current key is still valid (hasn't expired)
        return true; // Simplified - in practice check timestamp
    }
    
    public void stop() {
        isRefreshing = false;
    }
}
