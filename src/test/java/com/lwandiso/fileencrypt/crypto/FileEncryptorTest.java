package com.lwandiso.fileencrypt.crypto;

import com.lwandiso.fileencrypt.exception.CryptoOperationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class FileEncryptorTest {

    private final FileEncryptor encryptor = new FileEncryptor();

    @TempDir
    Path tempDir;

    @Test
    void encryptThenDecryptRestoresOriginalContent() throws IOException {
        Path original = tempDir.resolve("original.txt");
        Files.writeString(original, "This is a secret message.");

        Path encrypted = tempDir.resolve("encrypted.bin");
        Path decrypted = tempDir.resolve("decrypted.txt");

        encryptor.encryptFile(original, encrypted, "correct-password".toCharArray());
        encryptor.decryptFile(encrypted, decrypted, "correct-password".toCharArray());

        assertEquals("This is a secret message.", Files.readString(decrypted));
    }

    @Test
    void encryptedFileDoesNotContainPlaintext() throws IOException {
        Path original = tempDir.resolve("original.txt");
        String secret = "SUPER-SECRET-VALUE-12345";
        Files.writeString(original, secret);

        Path encrypted = tempDir.resolve("encrypted.bin");
        encryptor.encryptFile(original, encrypted, "password123".toCharArray());

        String encryptedContent = Files.readString(encrypted, StandardCharsets.ISO_8859_1);
        assertFalse(encryptedContent.contains(secret));
    }

    @Test
    void decryptingWithWrongPasswordFails() throws IOException {
        Path original = tempDir.resolve("original.txt");
        Files.writeString(original, "Confidential data");

        Path encrypted = tempDir.resolve("encrypted.bin");
        Path decrypted = tempDir.resolve("decrypted.txt");

        encryptor.encryptFile(original, encrypted, "right-password".toCharArray());

        assertThrows(CryptoOperationException.class, () ->
            encryptor.decryptFile(encrypted, decrypted, "wrong-password".toCharArray()));
    }

    @Test
    void decryptingATamperedFileFails() throws IOException {
        Path original = tempDir.resolve("original.txt");
        Files.writeString(original, "Data that must not be silently corrupted");

        Path encrypted = tempDir.resolve("encrypted.bin");
        Path decrypted = tempDir.resolve("decrypted.txt");

        encryptor.encryptFile(original, encrypted, "password".toCharArray());

        // Flip a byte well past the salt+IV header, inside the actual
        // ciphertext, to simulate corruption or tampering.
        byte[] bytes = Files.readAllBytes(encrypted);
        bytes[bytes.length - 1] ^= 0xFF;
        Files.write(encrypted, bytes);

        // GCM's authentication tag check must catch this rather than
        // silently returning corrupted plaintext.
        assertThrows(CryptoOperationException.class, () ->
            encryptor.decryptFile(encrypted, decrypted, "password".toCharArray()));
    }

    @Test
    void sameContentEncryptedTwiceProducesDifferentOutput() throws IOException {
        // Confirms the salt/IV are actually random per call, not reused —
        // if they were reused, identical plaintext would produce
        // identical ciphertext, which leaks information to an observer.
        Path original = tempDir.resolve("original.txt");
        Files.writeString(original, "Same content both times");

        Path encryptedA = tempDir.resolve("a.bin");
        Path encryptedB = tempDir.resolve("b.bin");

        encryptor.encryptFile(original, encryptedA, "password".toCharArray());
        encryptor.encryptFile(original, encryptedB, "password".toCharArray());

        assertFalse(Files.readAllBytes(encryptedA).length == 0);
        assertNotEquals(
            Files.readString(encryptedA, StandardCharsets.ISO_8859_1),
            Files.readString(encryptedB, StandardCharsets.ISO_8859_1)
        );
    }
}
