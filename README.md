# File Encryption Tool

A command-line tool that encrypts and decrypts files using AES-256 in GCM mode, with a password-derived key (PBKDF2). Zero external dependencies — everything used here (`javax.crypto`) is built into the JDK.

## Usage

```bash
mvn clean package
java -jar target/file-encryption-tool-1.0.0.jar encrypt notes.txt notes.txt.enc
java -jar target/file-encryption-tool-1.0.0.jar decrypt notes.txt.enc notes-restored.txt
```

You'll be prompted for a password (not echoed to the screen, and never passed as a command-line argument — arguments are visible in shell history).

## Security design decisions

- **AES-256-GCM, not CBC.** GCM is *authenticated* encryption — it detects tampering (a flipped bit, a truncated file, a corrupted download) and refuses to decrypt rather than silently returning garbage plaintext. This matters more in practice than the strength of the encryption itself.
- **PBKDF2 key derivation, not the raw password.** A password isn't a valid AES key on its own — wrong length, and far too easy to brute-force directly. PBKDF2 stretches it through 120,000 hashing rounds, making password-guessing attacks meaningfully slower.
- **A random salt per file.** Without a salt, encrypting two files with the same password would let an attacker precompute ("rainbow table") likely keys. The salt is stored in plaintext at the start of the output file — it doesn't need to be secret, only unique per file.
- **The password is cleared from memory after use** (`Arrays.fill(password, '\0')`), so it doesn't linger in the JVM heap longer than necessary.

## How the file format works

```
[16-byte salt][12-byte IV][AES-GCM ciphertext + 16-byte auth tag]
```

The salt and IV are written unencrypted at the start of the file — decryption reads them back out before deriving the key, so no separate key file or config is needed.

## Running tests

```bash
mvn test
```

Tests cover: successful round-trip encryption/decryption, wrong-password rejection, tampered-file rejection (a single flipped byte causes decryption to fail rather than silently returning corrupted data), and confirming two encryptions of the same content never produce identical ciphertext (proving the salt/IV are actually random per run).

## Possible extensions

- Directory/recursive encryption
- A GUI drag-and-drop version
- Support for asymmetric encryption (RSA) for sharing encrypted files without sharing a password

## License

MIT
