package com.crdroid.sandbox.security

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK
import android.os.SystemClock
import android.provider.Settings
import android.util.AtomicFile
import android.util.Base64
import android.util.Log
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONException
import org.json.JSONObject

enum class SecurityType {
    NONE,
    PIN,
    PASSWORD,
    PATTERN
}

enum class LockedAppBehavior {
    ON_LEAVE,
    TIMEOUT,
    ON_SCREEN_OFF,
    ON_KILL
}

enum class PrivateSectionBehavior {
    ON_LEAVE,
    TIMEOUT
}

class SandboxSecurityManager(private val context: Context) {

    private val store = CredentialStore(context)

    fun getSecurityType(): SecurityType {
        val type = getSecret(KEY_SECURITY_TYPE) ?: return SecurityType.NONE
        return try {
            SecurityType.valueOf(type)
        } catch (e: IllegalArgumentException) {
            SecurityType.NONE
        }
    }
    
    fun isSetup(): Boolean {
        return getSecurityType() != SecurityType.NONE && getSecret(KEY_CREDENTIAL_HASH) != null
    }
    
    fun setPin(pin: String): Boolean {
        if (pin.length < MIN_PIN_LENGTH || pin.length > MAX_PIN_LENGTH) {
            return false
        }
        if (!pin.all { it.isDigit() }) {
            return false
        }
        
        val hash = hashCredential(pin)
        return putSecrets(KEY_SECURITY_TYPE to SecurityType.PIN.name, KEY_CREDENTIAL_HASH to hash)
    }
    
    fun setPassword(password: String): Boolean {
        if (password.length < MIN_PASSWORD_LENGTH) {
            return false
        }
        
        val hash = hashCredential(password)
        return putSecrets(KEY_SECURITY_TYPE to SecurityType.PASSWORD.name, KEY_CREDENTIAL_HASH to hash)
    }
    
    fun setPattern(pattern: List<Int>): Boolean {
        if (pattern.size < MIN_PATTERN_LENGTH) {
            return false
        }
        
        val patternString = pattern.joinToString(",")
        val hash = hashCredential(patternString)
        return putSecrets(KEY_SECURITY_TYPE to SecurityType.PATTERN.name, KEY_CREDENTIAL_HASH to hash)
    }
    
    fun verifyCredential(credential: String): Boolean {
        return verifyStoredCredential(credential, KEY_CREDENTIAL_HASH)
    }

    /** Milliseconds until another credential attempt is accepted, or 0. */
    fun getLockoutRemainingMs(): Long {
        val until = getSecret(KEY_LOCKOUT_UNTIL)?.toLongOrNull() ?: return 0L
        val now = SystemClock.elapsedRealtime()
        // elapsedRealtime restarts at boot; a deadline too far ahead belongs to a previous boot.
        if (until - now > MAX_LOCKOUT_MS) return 0L
        return (until - now).coerceAtLeast(0L)
    }
    
    fun verifyPattern(pattern: List<Int>): Boolean {
        val patternString = pattern.joinToString(",")
        return verifyCredential(patternString)
    }
    
    enum class BiometricType {
        NONE,
        FINGERPRINT,
        FACE
    }

    fun isBiometricAvailable(): Boolean {
        val biometricManager = context.getSystemService(BiometricManager::class.java)
        return biometricManager?.canAuthenticate(BIOMETRIC_STRONG or BIOMETRIC_WEAK) == BiometricManager.BIOMETRIC_SUCCESS
    }
    
    fun getBiometricType(): BiometricType {
        val pm = context.packageManager
        if (pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)) {
            return BiometricType.FINGERPRINT
        }
        if (pm.hasSystemFeature(PackageManager.FEATURE_FACE)) {
            return BiometricType.FACE
        }
        return BiometricType.NONE
    }
    
    fun isBiometricEnabled(): Boolean {
        return Settings.Secure.getInt(context.contentResolver, KEY_BIOMETRIC_ENABLED, 0) == 1
    }
    
    fun setBiometricEnabled(enabled: Boolean) {
        Settings.Secure.putInt(context.contentResolver, KEY_BIOMETRIC_ENABLED, if (enabled) 1 else 0)
        if (!enabled) {
            setPreferBiometric(false)
        }
    }

    fun isPreferBiometric(): Boolean {
        return Settings.Secure.getInt(context.contentResolver, KEY_PREFER_BIOMETRIC, 0) == 1
    }

    fun setPreferBiometric(preferred: Boolean) {
        Settings.Secure.putInt(context.contentResolver, KEY_PREFER_BIOMETRIC, if (preferred) 1 else 0)
    }
    
    fun getPrivateSectionBehavior(): PrivateSectionBehavior {
        val behavior = Settings.Secure.getString(context.contentResolver, KEY_PRIVATE_SECTION_BEHAVIOR)
            ?: return PrivateSectionBehavior.ON_LEAVE
        return try {
            PrivateSectionBehavior.valueOf(behavior)
        } catch (e: IllegalArgumentException) {
            PrivateSectionBehavior.ON_LEAVE
        }
    }

    fun setPrivateSectionBehavior(behavior: PrivateSectionBehavior) {
        Settings.Secure.putString(context.contentResolver, KEY_PRIVATE_SECTION_BEHAVIOR, behavior.name)
    }
    
    fun getPrivateSectionTimeout(): Int {
        return Settings.Secure.getInt(context.contentResolver, KEY_PRIVATE_SECTION_TIMEOUT, DEFAULT_TIMEOUT_SECONDS)
    }
    
    fun setPrivateSectionTimeout(seconds: Int) {
        Settings.Secure.putInt(context.contentResolver, KEY_PRIVATE_SECTION_TIMEOUT, seconds)
    }

    fun getLockTimeout(): Int {
        return getPrivateSectionTimeout()
    }

    fun setLockTimeout(seconds: Int) {
        setPrivateSectionTimeout(seconds)
    }

    fun getLockedAppTimeout(): Int {
        return Settings.Secure.getInt(context.contentResolver, KEY_LOCKED_APP_TIMEOUT, DEFAULT_TIMEOUT_SECONDS)
    }
    
    fun setLockedAppTimeout(seconds: Int) {
        Settings.Secure.putInt(context.contentResolver, KEY_LOCKED_APP_TIMEOUT, seconds)
    }
    
    fun getLastUnlockTime(): Long {
        return Settings.Secure.getLong(context.contentResolver, KEY_LAST_UNLOCK_TIME, 0L)
    }
    
    fun setLastUnlockTime(time: Long = System.currentTimeMillis()) {
        Settings.Secure.putLong(context.contentResolver, KEY_LAST_UNLOCK_TIME, time)
    }
    
    fun isTimeoutExpired(): Boolean {
        if (getPrivateSectionBehavior() != PrivateSectionBehavior.TIMEOUT) return false
        val elapsed = System.currentTimeMillis() - getLastUnlockTime()
        return elapsed > getPrivateSectionTimeout() * 1000L
    }
    
    private fun hashCredential(credential: String): String {
        val salt = ByteArray(CREDENTIAL_SALT_BYTES).also { SecureRandom().nextBytes(it) }
        val hash = deriveCredential(credential, salt, PBKDF2_ITERATIONS)
        return listOf(
            PBKDF2_PREFIX,
            PBKDF2_ITERATIONS.toString(),
            Base64.encodeToString(salt, Base64.NO_WRAP),
            Base64.encodeToString(hash, Base64.NO_WRAP)
        ).joinToString(CREDENTIAL_HASH_SEPARATOR)
    }

    private fun verifyStoredCredential(credential: String, setting: String): Boolean {
        if (getLockoutRemainingMs() > 0) return false
        val storedHash = getSecret(setting) ?: return false
        val isLegacy = isLegacyHash(storedHash)
        val matches = if (isLegacy) {
            MessageDigest.isEqual(
                legacyHash(credential).toByteArray(UTF_8),
                storedHash.toByteArray(UTF_8)
            )
        } else {
            verifyPbkdf2Hash(credential, storedHash)
        }
        val needsRehash = isLegacy || isMigrationNeeded(storedHash)
        if (matches && needsRehash) {
            putSecrets(setting to hashCredential(credential))
        }
        recordAttempt(matches)
        return matches
    }

    /** Locks out further attempts for a growing period after every [ATTEMPTS_PER_LOCKOUT] failures. */
    private fun recordAttempt(success: Boolean) {
        if (success) {
            putSecrets(KEY_FAILED_ATTEMPTS to null, KEY_LOCKOUT_UNTIL to null)
            return
        }
        val failed = (getSecret(KEY_FAILED_ATTEMPTS)?.toIntOrNull() ?: 0) + 1
        if (failed % ATTEMPTS_PER_LOCKOUT != 0) {
            putSecrets(KEY_FAILED_ATTEMPTS to failed.toString())
            return
        }
        val step = (failed / ATTEMPTS_PER_LOCKOUT - 1).coerceAtMost(16)
        val lockout = (BASE_LOCKOUT_MS shl step).coerceAtMost(MAX_LOCKOUT_MS)
        putSecrets(
            KEY_FAILED_ATTEMPTS to failed.toString(),
            KEY_LOCKOUT_UNTIL to (SystemClock.elapsedRealtime() + lockout).toString()
        )
    }

    private fun getSecret(key: String): String? {
        migrateSecrets()
        return store.read()[key]
    }

    private fun putSecrets(vararg entries: Pair<String, String?>): Boolean {
        migrateSecrets()
        return store.update { values ->
            for ((key, value) in entries) {
                if (value == null) values.remove(key) else values[key] = value
            }
        }
    }

    /**
     * Moves the credential out of Settings.Secure, which adb and apps granted
     * WRITE_SECURE_SETTINGS can read, into this app's private storage.
     */
    private fun migrateSecrets() {
        if (store.read().containsKey(KEY_MIGRATED)) return
        val resolver = context.contentResolver
        val migrated = store.update { values ->
            for (key in SECRET_KEYS) {
                Settings.Secure.getString(resolver, key)?.let { values[key] = it }
            }
            values[KEY_MIGRATED] = "1"
        }
        if (migrated) {
            SECRET_KEYS.forEach { Settings.Secure.putString(resolver, it, null) }
        }
    }

    private fun verifyPbkdf2Hash(credential: String, storedHash: String): Boolean {
        val parts = storedHash.split(CREDENTIAL_HASH_SEPARATOR)
        if (parts.size != 4 || parts[0] != PBKDF2_PREFIX) return false
        val iterations = parts[1].toIntOrNull()
            ?.takeIf { it in MIN_PBKDF2_ITERATIONS..MAX_PBKDF2_ITERATIONS } ?: return false
        if (parts[2].length != ENCODED_SALT_LENGTH ||
            parts[3].length != ENCODED_HASH_LENGTH) return false
        return try {
            val salt = Base64.decode(parts[2], Base64.NO_WRAP)
            val expected = Base64.decode(parts[3], Base64.NO_WRAP)
            if (salt.size != CREDENTIAL_SALT_BYTES || expected.size != CREDENTIAL_HASH_BYTES) {
                return false
            }
            val actual = deriveCredential(credential, salt, iterations)
            MessageDigest.isEqual(expected, actual)
        } catch (e: IllegalArgumentException) {
            false
        }
    }

    private fun isMigrationNeeded(storedHash: String): Boolean {
        val parts = storedHash.split(CREDENTIAL_HASH_SEPARATOR)
        if (parts.size != 4 || parts[0] != PBKDF2_PREFIX) return false
        val iterations = parts[1].toIntOrNull() ?: return false
        return iterations != PBKDF2_ITERATIONS
    }

    private fun deriveCredential(credential: String, salt: ByteArray, iterations: Int): ByteArray =
        runBlocking(Dispatchers.Default) {
            val spec = PBEKeySpec(credential.toCharArray(), salt, iterations, CREDENTIAL_HASH_BYTES * 8)
            try {
                SecretKeyFactory.getInstance(PBKDF2_ALGORITHM).generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
        }

    private fun isLegacyHash(hash: String): Boolean =
        hash.length == LEGACY_HASH_LENGTH && hash.all { it.isDigit() || it in 'a'..'f' }

    private fun legacyHash(credential: String): String {
        val bytes = MessageDigest.getInstance("SHA-256")
            .digest(credential.toByteArray(UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }
    
    fun getLockedAppBehavior(): LockedAppBehavior {
        return try {
            val ordinal = Settings.Secure.getInt(
                context.contentResolver,
                SETTING_LOCKED_APP_BEHAVIOR,
                LockedAppBehavior.ON_LEAVE.ordinal
            )
            LockedAppBehavior.entries.getOrElse(ordinal) { LockedAppBehavior.ON_LEAVE }
        } catch (e: Exception) {
            LockedAppBehavior.ON_LEAVE
        }
    }
    
    fun setLockedAppBehavior(behavior: LockedAppBehavior) {
        Settings.Secure.putInt(
            context.contentResolver,
            SETTING_LOCKED_APP_BEHAVIOR,
            behavior.ordinal
        )
    }
    
    fun setSecurityQuestion(question: String, answer: String) {
        val answerHash = hashCredential(answer.lowercase().trim())
        putSecrets(KEY_SECURITY_QUESTION to question, KEY_SECURITY_ANSWER to answerHash)
    }
    
    fun getSecurityQuestion(): String? {
        return getSecret(KEY_SECURITY_QUESTION)
    }
    
    fun hasSecurityQuestion(): Boolean {
        return getSecurityQuestion() != null && getSecret(KEY_SECURITY_ANSWER) != null
    }
    
    fun verifySecurityAnswer(answer: String): Boolean {
        return verifyStoredCredential(answer.lowercase().trim(), KEY_SECURITY_ANSWER)
    }
    
    fun clearCredentials() {
        putSecrets(
            KEY_SECURITY_TYPE to SecurityType.NONE.name,
            KEY_CREDENTIAL_HASH to null,
            KEY_SECURITY_QUESTION to null,
            KEY_SECURITY_ANSWER to null,
            KEY_FAILED_ATTEMPTS to null,
            KEY_LOCKOUT_UNTIL to null
        )
        Settings.Secure.putInt(context.contentResolver, KEY_BIOMETRIC_ENABLED, 0)
    }
    
    companion object {
        private const val KEY_SECURITY_TYPE = "sandbox_security_type"
        private const val KEY_CREDENTIAL_HASH = "sandbox_credential_hash"
        private const val KEY_PRIVATE_SECTION_BEHAVIOR = "sandbox_private_section_behavior"
        private const val KEY_PRIVATE_SECTION_TIMEOUT = "sandbox_lock_timeout"
        private const val KEY_LOCKED_APP_TIMEOUT = "sandbox_locked_app_timeout"
        private const val KEY_LAST_UNLOCK_TIME = "sandbox_last_unlock_time"
        private const val KEY_BIOMETRIC_ENABLED = "sandbox_biometric_enabled"
        private const val KEY_PREFER_BIOMETRIC = "sandbox_prefer_biometric"
        private const val KEY_SECURITY_QUESTION = "sandbox_security_question"
        private const val KEY_SECURITY_ANSWER = "sandbox_security_answer"
        private const val KEY_FAILED_ATTEMPTS = "failed_attempts"
        private const val KEY_LOCKOUT_UNTIL = "lockout_until"
        private const val KEY_MIGRATED = "migrated_from_settings"
        private val SECRET_KEYS = listOf(
            KEY_SECURITY_TYPE, KEY_CREDENTIAL_HASH, KEY_SECURITY_QUESTION, KEY_SECURITY_ANSWER
        )
        private const val ATTEMPTS_PER_LOCKOUT = 5
        private const val BASE_LOCKOUT_MS = 30_000L
        private const val MAX_LOCKOUT_MS = 60 * 60_000L
        private const val PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256"
        private const val PBKDF2_PREFIX = "pbkdf2_sha256"
        private const val CREDENTIAL_HASH_SEPARATOR = ":"
        private const val PBKDF2_ITERATIONS = 20_000
        private const val MIN_PBKDF2_ITERATIONS = 10_000
        private const val MAX_PBKDF2_ITERATIONS = 1_000_000
        private const val CREDENTIAL_SALT_BYTES = 16
        private const val CREDENTIAL_HASH_BYTES = 32
        private const val ENCODED_SALT_LENGTH = 24
        private const val ENCODED_HASH_LENGTH = 44
        private const val LEGACY_HASH_LENGTH = 64
        const val SETTING_LOCKED_APP_BEHAVIOR = "sandbox_locked_app_behavior"
        
        const val MIN_PIN_LENGTH = 4
        const val MAX_PIN_LENGTH = 16
        const val MIN_PASSWORD_LENGTH = 4
        const val MIN_PATTERN_LENGTH = 4
        const val DEFAULT_TIMEOUT_SECONDS = 30
        
        val SECURITY_QUESTIONS = listOf(
            "What is your pet's name?",
            "What city were you born in?",
            "What is your favorite movie?",
            "What is your mother's maiden name?",
            "What was your first car?"
        )
    }
}

/**
 * Small key-value file in device protected storage. It is read on every access because the
 * main and :auth processes both write it.
 */
private class CredentialStore(context: Context) {
    private val file = AtomicFile(
        File(context.createDeviceProtectedStorageContext().filesDir, "sandbox_credentials.json")
    )

    fun read(): MutableMap<String, String> = synchronized(LOCK) { readLocked() }

    fun update(block: (MutableMap<String, String>) -> Unit): Boolean = synchronized(LOCK) {
        val values = readLocked()
        block(values)
        val out = try {
            file.startWrite()
        } catch (e: IOException) {
            Log.e(TAG, "Failed to open credential store", e)
            return false
        }
        try {
            out.write(JSONObject(values as Map<*, *>).toString().toByteArray(UTF_8))
            file.finishWrite(out)
            true
        } catch (e: IOException) {
            file.failWrite(out)
            Log.e(TAG, "Failed to write credential store", e)
            false
        }
    }

    private fun readLocked(): MutableMap<String, String> {
        val values = mutableMapOf<String, String>()
        if (!file.baseFile.exists()) return values
        try {
            val json = JSONObject(String(file.readFully(), UTF_8))
            json.keys().forEach { key -> values[key] = json.getString(key) }
        } catch (e: IOException) {
            Log.e(TAG, "Failed to read credential store", e)
        } catch (e: JSONException) {
            Log.e(TAG, "Corrupt credential store", e)
        }
        return values
    }

    private companion object {
        const val TAG = "SandboxCredentials"
        val LOCK = Any()
    }
}
