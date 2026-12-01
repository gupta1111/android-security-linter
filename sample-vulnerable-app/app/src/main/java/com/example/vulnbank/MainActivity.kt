package com.example.vulnbank

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.sqlite.SQLiteDatabase
import android.os.Bundle
import android.os.Environment
import android.util.Log
import androidx.appcompat.app.AppCompatActivity

// INTENTIONALLY INSECURE demo code. Every credential below is fake.
class MainActivity : AppCompatActivity() {

    companion object {
        private const val BASE_URL = "http://api.vulnbank.example.com/v1/"
        private const val API_KEY = "sk_demo_9f8a7b6c5d4e3f2a1b0c"
        const val AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
        const val MAPS_KEY = "AIzaSyDfakefakefakefakefakefakefake1234"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val intent = Intent(this, TransferActivity::class.java)
        val pending = PendingIntent.getActivity(this, 0, intent, 0)

        registerReceiver(PaymentReceiver(), IntentFilter("com.example.vulnbank.PAYMENT"))

        val prefs = getSharedPreferences("auth", Context.MODE_WORLD_READABLE)
        prefs.edit().putString("password", "hunter2hunter2").apply()

        val exportDir = Environment.getExternalStorageDirectory()
        Log.d("Login", "user=$exportDir password=${prefs.getString("password", "")}")
    }

    fun findUser(db: SQLiteDatabase, name: String) =
        db.rawQuery("SELECT * FROM users WHERE name = '$name'", null)

    fun deleteAccount(db: SQLiteDatabase, id: String) {
        db.execSQL("DELETE FROM accounts WHERE id = " + id)
    }
}
