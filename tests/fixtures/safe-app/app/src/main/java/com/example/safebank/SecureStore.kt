package com.example.safebank

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.sqlite.SQLiteDatabase
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

// Secure counterparts of everything the demo "vulnbank" app gets wrong.
class SecureStore(private val context: Context) {

    companion object {
        private const val TAG = "SecureStore"
        private const val BASE_URL = "https://api.example.com/v1/"
        private const val PREF_PASSWORD = "pref_password"   // a key name, not a secret
    }

    private val prefs by lazy {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            context, "secure_prefs", masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    fun saveToken(token: String) {
        prefs.edit().putString("token", token).apply()
        Log.d(TAG, "token refreshed")
    }

    fun encrypt(key: javax.crypto.SecretKey, data: ByteArray): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        return iv + cipher.doFinal(data)
    }

    fun findUser(db: SQLiteDatabase, name: String) =
        db.rawQuery("SELECT * FROM users WHERE name = ?", arrayOf(name))

    fun openSettings(): PendingIntent =
        PendingIntent.getActivity(
            context, 0, Intent(context, SettingsActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )

    fun listen(receiver: android.content.BroadcastReceiver) {
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter("com.example.safebank.EVENT"),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
    }
}
