package com.lwandiso.fileencrypt.crypto;

import com.lwandiso.fileencrypt.exception.CryptoOperationException;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Encrypts and decrypts files with AES-256 in GCM mode, using a
 * password-derived key (PBKDF2). A few deliberate choices worth
 * explaining, since "just use AES" hides most of the actual security
 * decisions:
 *
 * <ul>
 *   <li><b>GCM, not CBC</b> — GCM is authenticated encryption: it
 *   detects tampering (a flipped bit, a truncated file) and refuses
 *   to decrypt, rather than silently returning corrupted plaintext
 *   the way CBC would. This matters more than the encryption itself
 *   in most real attacks.</li>
 *   <li><b>PBKDF2 key derivation, not the raw password</b> — using a
 *   user's password directly as an AES key is both the wrong length
 *   and trivially weak. PBKDF2 stretches it through many hashing
 *   rounds, making brute-force password guessing far slower.</li>
 *   <li><b>A random salt per file</b> — without a salt, two files
 *   encrypted with the same password would produce related keys,
 *   and precomputed rainbow-table attacks become possible. The salt
 *   doesn't need to be secret, only random and unique — it's stored
 *   in plaintext at the start of the output file.</li>
 * </ul>
 */
public class FileEncryptor {

    private static final int SALT_LENGTH_BYTES = 16;
    private static final int IV_LENGTH_BYTES = 12;      // standard/recommended IV size for GCM
    private static final int GCM_TAG_LENGTH_BITS = 128; // the authentication tag appended after ciphertext
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int KEY_LENGTH_BITS = 256;

    private final SecureRandom secureRandom = new SecureRandom();

    public void encryptFile(Path inputFile, Path outputFile, char[] password) {
        byte[] salt = randomBytes(SALT_LENGTH_BYTES);
        byte[] iv = randomBytes(IV_LENGTH_BYTES);

        try (InputStream in = new BufferedInputStream(new FileInputStream(inputFile.toFile()));
             OutputStream out = new BufferedOutputStream(new FileOutputStream(outputFile.toFile()))) {

            // The salt and IV don't need to be secret — only the derived key
            // and the plaintext do — so they're written in plain at the
            // start of the file, and read back the same way on decrypt.
            out.write(salt);
            out.write(iv);

            SecretKeySpec key = deriveKey(password, salt);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

            try (CipherOutputStream cipherOut = new CipherOutputStream(out, cipher)) {
                in.transferTo(cipherOut);
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptoOperationException("Failed to encrypt file: " + inputFile, e);
        } finally {
            Arrays.fill(password, '\0'); // don't leave the password sitting in memory longer than needed
        }
    }

    public void decryptFile(Path inputFile, Path outputFile, char[] password) {
        try (InputStream in = new BufferedInputStream(new FileInputStream(inputFile.toFile()));
             OutputStream out = new BufferedOutputStream(new FileOutputStream(outputFile.toFile()))) {

            byte[] salt = in.readNBytes(SALT_LENGTH_BYTES);
            byte[] iv = in.readNBytes(IV_LENGTH_BYTES);
            if (salt.length != SALT_LENGTH_BYTES || iv.length != IV_LENGTH_BYTES) {
                throw new CryptoOperationException(
                    "File is too short to be a valid encrypted file: " + inputFile, null);
            }

            SecretKeySpec key = deriveKey(password, salt);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

            try (CipherInputStream cipherIn = new CipherInputStream(in, cipher)) {
                cipherIn.transferTo(out);
            }
        } catch (AEADBadTagException e) {
            // GCM's authentication check failed — either the password was
            // wrong (so the derived key was wrong) or the file was
            // modified/corrupted after encryption. There's no way to tell
            // which from here, which is itself the point: don't leak which
            // one it was to an attacker probing passwords.
            throw new CryptoOperationException(
                "Decryption failed — wrong password or corrupted/tampered file: " + inputFile, e);
        } catch (IOException | GeneralSecurityException e) {
            throw new CryptoOperationException("Failed to decrypt file: " + inputFile, e);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private SecretKeySpec deriveKey(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, KEY_LENGTH_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        secureRandom.nextBytes(bytes);
        return bytes;
    }
}
