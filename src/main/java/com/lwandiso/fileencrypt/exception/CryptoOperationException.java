package com.lwandiso.fileencrypt.exception;

/**
 * Wraps the checked crypto exceptions (BadPaddingException,
 * InvalidKeyException, etc.) into one unchecked type. Callers rarely
 * care exactly which of the half-dozen javax.crypto exceptions fired —
 * they care that decryption failed and why, most commonly because of
 * a wrong password or a corrupted/tampered file.
 */
public class CryptoOperationException extends RuntimeException {
    public CryptoOperationException(String message, Throwable cause) {
        super(message, cause);
    }
}
