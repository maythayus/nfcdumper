package com.maythayus.vigik

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import android.content.IntentFilter
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.util.Log
import java.io.IOException

class VigikHceActivity : AppCompatActivity() {
    private val TAG = "VigikHCE"
    private val nfcAdapter: NfcAdapter? by lazy { NfcAdapter.getDefaultAdapter(this) }
    private var hceService: VigikHceService? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        // Démarrer le service HCE dès le lancement
        startHceService()
        
        // Afficher un message de statut
        val statusText = "📱 NFC HCE Vigik - Mode simulation actif\n" +
                "🎯 UID: 44 2E 86 37\n" +
                "🔐 MIFARE Classic Crypto-1\n" +
                "⏳ En attente d'une connexion NFC..."
        
        // On peut afficher ce texte dans la barre de statut ou via Toast
        // Pour l'instant, on logge
        Log.i(TAG, statusText)
    }

    override fun onResume() {
        super.onResume()
        
        // Activer le mode HCE si le NFC est disponible
        if (nfcAdapter != null && nfcAdapter.isEnabled) {
            val filter = IntentFilter().apply {
                addAction(NfcAdapter.ACTION_TECH_DISCOVERY_FILTER)
                addAction(NfcAdapter.ACTION_TAG_DISCOVERED)
                
                // Filtre pour les tags IsoDep
                val isoDepTech = try {
                    IsoDep::class.java.name
                } catch (e: ClassNotFoundException) {
                    "IsoDep"
                }
                addType(isoDepTech)
            }
            
            nfcAdapter.enableForegroundDispatch(this, filter)
            Log.i(TAG, "✅ NFC HCE activé - en attente d'une connexion")
        } else {
            Log.w(TAG, "⚠️ NFC désactivé ou non disponible")
        }
    }

    override fun onPause() {
        super.onPause()
        stopHceService()
    }

    private fun startHceService() {
        val intent = Intent(this, VigikHceService::class.java)
        startForegroundService(intent)
        
        // Attendre un peu pour que le service démarre
        try {
            Thread.sleep(1000)
        } catch (e: InterruptedException) {}
        
        Log.i(TAG, "✅ Service HCE Vigik démarré")
    }

    private fun stopHceService() {
        val intent = Intent(this, VigikHceService::class.java)
        stopService(intent)
        Log.i(TAG, "⏸ Service HCE Vigik arrêté")
    }
}
