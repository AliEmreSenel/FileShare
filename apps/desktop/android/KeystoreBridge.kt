package io.fileshare.desktop

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed AndroidKeyStore AES-256-GCM wrapper for storing and
 * recovering 32-byte Ed25519 identity seeds on Android.
 *
 * Returns `null` cleanly if KeyStore is unavailable on a device/emulator so the
 * Rust caller can fall back to app-private 0600 file storage without crashing.
 */
object KeystoreBridge {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS_PREFIX = "io.fileshare.identity."
    private const val GCM_TAG_BITS = 128
    private const val IV_LEN = 12

    private fun ensureWrappingKey(alias: String): SecretKey? {
        return try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = ks.getKey(alias, null) as? SecretKey
            if (existing != null) return existing
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
            gen.init(spec)
            gen.generateKey()
        } catch (_: Throwable) {
            null
        }
    }

    @JvmStatic
    fun sealSeed(context: Context, slug: String, seed: ByteArray): Boolean {
        if (seed.size != 32) return false
        val key = ensureWrappingKey("$KEY_ALIAS_PREFIX$slug") ?: return false
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val iv = cipher.iv
            val ct = cipher.doFinal(seed)
            val payload = ByteArray(iv.size + ct.size)
            System.arraycopy(iv, 0, payload, 0, iv.size)
            System.arraycopy(ct, 0, payload, iv.size, ct.size)
            val file = wrappedFile(context, slug)
            file.parentFile?.mkdirs()
            file.writeText(Base64.encodeToString(payload, Base64.NO_WRAP))
            true
        } catch (_: Throwable) {
            false
        }
    }

    @JvmStatic
    fun unsealSeed(context: Context, slug: String): ByteArray? {
        val file = wrappedFile(context, slug)
        if (!file.exists()) return null
        val key = ensureWrappingKey("$KEY_ALIAS_PREFIX$slug") ?: return null
        return try {
            val raw = Base64.decode(file.readText().trim(), Base64.DEFAULT)
            if (raw.size <= IV_LEN + 16) return null
            val iv = raw.copyOfRange(0, IV_LEN)
            val ct = raw.copyOfRange(IV_LEN, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plain = cipher.doFinal(ct)
            if (plain.size == 32) plain else null
        } catch (_: Throwable) {
            null
        }
    }

    @JvmStatic
    fun deleteSeed(context: Context, slug: String) {
        try {
            wrappedFile(context, slug).delete()
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            ks.deleteEntry("$KEY_ALIAS_PREFIX$slug")
        } catch (_: Throwable) {
        }
    }

    private fun wrappedFile(context: Context, slug: String): File {
        val safe = slug.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return File(context.noBackupFilesDir, "fileshare-keystore/$safe.wrapped")
    }
}
