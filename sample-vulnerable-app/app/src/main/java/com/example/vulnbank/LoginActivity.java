package com.example.vulnbank;

import android.content.SharedPreferences;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.util.Log;
import androidx.appcompat.app.AppCompatActivity;

import java.security.MessageDigest;
import java.util.Random;

// INTENTIONALLY INSECURE demo code. Every credential below is fake.
public class LoginActivity extends AppCompatActivity {

    private static final String ADMIN_PASSWORD = "Adm1n@2024!";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
    }

    String hashPin(String pin) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(pin.getBytes()));
    }

    String newSessionId() {
        return Long.toString(new Random().nextLong());
    }

    void remember(SharedPreferences prefs, String token) {
        Log.d("Login", "session token=" + token);
        prefs.edit().putString("auth_token", token).apply();
    }

    android.database.Cursor lookup(SQLiteDatabase db, String name) {
        return db.rawQuery("SELECT * FROM users WHERE name = '" + name + "'", null);
    }

    void legacyCheck(String input) {
        // asl-ignore: ASL101 (demo of an accepted, documented exception)
        String backdoorPassword = "Ignored-Example-9";
    }
}
