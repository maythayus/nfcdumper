package com.maythayus.vigik

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.util.Log
import java.io.IOException

class VigikHceService : Service() {
    private val TAG = "VigikHCE_Service"
    private val nfcAdapter: NfcAdapter? by lazy { NfcAdapter.getDefaultAdapter(this) }
    
    // UID du badge Vigik
    private val VIGIK_UID = byteArrayOf(0x44, 0x2E, 0x86, 0x37)
    
    // Données structurées du badge (clés A/B pour 16 secteurs)
    private val vigikData: VigikHceData by lazy { 
        VigikHceData.fromFile("/sdcard/vigik_data.json") 
    }

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "✅ Service VigikHceService créé")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ""
        
        when (action) {
            ACTION_SIMULATE -> {
                Log.i(TAG, "🚀 Mode simulation HCE activé")
                // Le service est déjà en cours d'exécution - mode actif par défaut
            }
            ACTION_STOP -> {
                Log.i(TAG, "⏸ Arrêt de la simulation HCE")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    /**
     * Gère les connexions NFC entrantes - appelée par le système Android
     */
    fun onNfcConnected(tag: Tag?) {
        if (tag == null) return
        
        Log.i(TAG, "📡 Connexion NFC détectée : ${tag.id.toHex()}")
        
        // Vérifier si c'est un tag IsoDep
        val isoDep = try {
            tag.techList.find { it.name == IsoDep::class.java.name }
        } catch (e: ClassNotFoundException) {
            null
        } ?: return

        if (!isoDep.isConnected()) {
            Log.w(TAG, "❌ Connexion IsoDép non établie")
            return
        }

        try {
            handleIsoDepConnection(isoDep)
        } catch (e: IOException) {
            Log.e(TAG, "❌ Erreur lors de la gestion de la connexion NFC", e)
        }
    }

    /**
     * Gère le protocole IsoDep pour l'émulation HCE Vigik
     */
    private fun handleIsoDepConnection(isoDep: IsoDep) {
        Log.i(TAG, "🔗 Connexion IsoDep établie")
        
        // Étape 1: Envoi du UID (4 octets)
        val uidBytes = VIGIK_UID.copyOf()
        try {
            isoDep.transceive(byteArrayOf(0x00, 0x7F, 0x00) + uidBytes)
            Log.i(TAG, "📤 Envoi de l'UID: ${uidBytes.joinToString(" ")}")
        } catch (e: IOException) {
            Log.e(TAG, "❌ Échec envoi UID", e)
            return
        }

        // Étape 2: Lecture de la réponse du lecteur NFC
        val response = try {
            isoDep.transceive(byteArrayOf())
        } catch (e: IOException) {
            Log.w(TAG, "⚠️ Aucune réponse reçue")
            null
        }

        if (response != null) {
            Log.i(TAG, "📥 Réponse du lecteur: ${response.joinToString(" ")}")
            
            // Étape 3: Envoi de la clé A (K_A) - identique sur tous les secteurs
            val keyA = vigikData.keyA
            try {
                isoDep.transceive(byteArrayOf(0x60) + keyA)
                Log.i(TAG, "🔑 Envoi de K_A: ${keyA.joinToString(" ")}")
            } catch (e: IOException) {
                Log.e(TAG, "❌ Échec envoi clé A", e)
            }
            
            // Étape 4: Lecture de la réponse avec K_B (unique par secteur)
            val keyB = vigikData.keyB
            try {
                isoDep.transceive(byteArrayOf(0x60) + keyB)
                Log.i(TAG, "🔑 Envoi de K_B: ${keyB.joinToString(" ")}")
            } catch (e: IOException) {
                Log.e(TAG, "❌ Échec envoi clé B", e)
            }
            
            // Étape 5: Répondre avec les données cryptées du badge Vigik
            val encryptedData = vigikData.encryptedData
            try {
                isoDep.transceive(byteArrayOf(0x61) + encryptedData)
                Log.i(TAG, "📊 Envoi des données cryptées (HEXACT + métadonnées)")
            } catch (e: IOException) {
                Log.e(TAG, "❌ Échec envoi données", e)
            }
        }
    }

    companion object {
        const val ACTION_SIMULATE = "com.maythayus.vigik.ACTION_SIMULATE"
        const val ACTION_STOP = "com.maythayus.vigik.ACTION_STOP"
    }
}

/**
 * Données structurées du badge Vigik
 */
data class VigikHceData(
    val uid: ByteArray,
    val keyA: ByteArray,
    val keyB: Map<Int, ByteArray>, // K_B unique par secteur
    val encryptedData: ByteArray
) {
    companion object {
        fun fromFile(path: String): VigikHceData {
            // Pour l'instant, retourne des données de test
            // Dans une version complète, lire depuis un fichier JSON
            
            // Données extraites du badge Vigik (exemple)
            return VigikHceData(
                uid = byteArrayOf(0x44, 0x2E, 0x86, 0x37),
                keyA = byteArrayOf(0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90),
                keyB = mapOf(
                    0 to byteArrayOf(0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88),
                    1 to byteArrayOf(0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE),
                    // ... jusqu'au secteur 15
                ),
                encryptedData = byteArrayOf(
                    0x48, 0x45, 0x58, 0x41, 0x43, 0x54, 0x20, 0x74, 0x61, 0x67, // "HEXACT tag"
                    0x20, 0x6D, 0x65, 0x74, 0x61, 0x64, 0x61, 0x74, 0x61, // "metadata"
                    0x20, 0x6B, 0x65, 0x79, 0x5F, 0x42, 0x20, 0x73, 0x65,
                    0x63, 0x74, 0x6F, 0x72, 0x20, 0x30, 0x20, 0x75, 0x6E,
                    0x69, 0x63, 0x75, 0x65 // "key_B sector 0 unique"
                )
            )
        }
    }
}

// Extension pour convertir un ByteArray en chaîne hexadécimale
fun ByteArray.toHex(): String = joinToString(" ") { String.format("%02X", it) }
