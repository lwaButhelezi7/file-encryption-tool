package com.lwandiso.fileencrypt.cli;

import com.lwandiso.fileencrypt.crypto.FileEncryptor;
import com.lwandiso.fileencrypt.exception.CryptoOperationException;

import java.io.Console;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Usage:
 *   java -jar file-encryption-tool.jar encrypt <inputFile> <outputFile>
 *   java -jar file-encryption-tool.jar decrypt <inputFile> <outputFile>
 *
 * The password is read from the terminal without echoing it to the
 * screen (via Console.readPassword), rather than as a command-line
 * argument — arguments are visible in shell history and process
 * lists, which would defeat the point of encrypting anything.
 */
public class Main {

    public static void main(String[] args) {
        if (args.length != 3 || (!args[0].equals("encrypt") && !args[0].equals("decrypt"))) {
            printUsage();
            System.exit(1);
        }

        String mode = args[0];
        Path inputFile = Path.of(args[1]);
        Path outputFile = Path.of(args[2]);

        if (!Files.exists(inputFile)) {
            System.err.println("Error: input file does not exist: " + inputFile);
            System.exit(1);
        }

        char[] password = readPassword();
        FileEncryptor encryptor = new FileEncryptor();

        try {
            if (mode.equals("encrypt")) {
                encryptor.encryptFile(inputFile, outputFile, password);
                System.out.println("Encrypted \"" + inputFile + "\" -> \"" + outputFile + "\"");
            } else {
                encryptor.decryptFile(inputFile, outputFile, password);
                System.out.println("Decrypted \"" + inputFile + "\" -> \"" + outputFile + "\"");
            }
        } catch (CryptoOperationException e) {
            System.err.println("Error: " + e.getMessage());
            System.exit(1);
        }
    }

    private static char[] readPassword() {
        Console console = System.console();
        if (console != null) {
            return console.readPassword("Password: ");
        }
        // Falls back to a visible prompt when there's no attached console
        // (e.g. running inside some IDEs) — Console.readPassword needs a
        // real terminal and returns null otherwise.
        System.out.print("Password (will be visible — no console attached): ");
        return new java.util.Scanner(System.in).nextLine().toCharArray();
    }

    private static void printUsage() {
        System.out.println("""
            File Encryption Tool

            Usage:
              encrypt <inputFile> <outputFile>   Encrypt a file
              decrypt <inputFile> <outputFile>   Decrypt a file

            Example:
              java -jar file-encryption-tool.jar encrypt notes.txt notes.txt.enc
              java -jar file-encryption-tool.jar decrypt notes.txt.enc notes-restored.txt
            """);
    }
}
