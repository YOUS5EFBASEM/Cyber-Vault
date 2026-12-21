package vault.security;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;

public class AESCipher implements CipherMechanism {

    private static final String KEY_ALGORITHM = "AES";
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BYTES = 16;
    private static final int GCM_TAG_LENGTH_BITS = GCM_TAG_LENGTH_BYTES * 8;
    private static final int SALT_LENGTH_BYTES = 16;
    private static final int ITERATIONS = 210000;
    private static final int KEY_LENGTH = 256;

    private static final String VAULT_DATA_FILENAME = "vault-data.db";
    private static final String SALT_FILENAME = "client_salt.bin";
    private static final Path VAULT_BASE_DIR = resolveVaultBaseDir();
    private static final Path VAULT_DATA_FILE_PATH = VAULT_BASE_DIR.resolve(VAULT_DATA_FILENAME);
    private static final Path SALT_FILE_PATH = VAULT_BASE_DIR.resolve(SALT_FILENAME);

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static Path resolveVaultBaseDir() {
        String userHome = System.getProperty("user.home");
        if (userHome == null || userHome.isBlank()) {
            throw new IllegalStateException("System property 'user.home' is not set");
        }
        return Paths.get(userHome, ".vaultsecurity").toAbsolutePath().normalize();
    }

    public static Path getVaultBaseDir() {
        return VAULT_BASE_DIR;
    }

    public static Path getVaultDataFilePath() {
        return VAULT_DATA_FILE_PATH;
    }

    public static Path getSaltFilePath() {
        return SALT_FILE_PATH;
    }

    public static void ensureSaltExists() {
        try {
            Files.createDirectories(VAULT_BASE_DIR);
            if (Files.exists(SALT_FILE_PATH)) {
                loadAndValidateSalt();
                return;
            }
            byte[] salt = new byte[SALT_LENGTH_BYTES];
            SECURE_RANDOM.nextBytes(salt);
            Files.write(
                    SALT_FILE_PATH,
                    salt,
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE
            );
            FileAccess.lockDown(SALT_FILE_PATH);
            FileAccess.lockDown(VAULT_BASE_DIR);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to initialize salt file at: " + SALT_FILE_PATH, e);
        }
    }

    public static String deriveKey(String password) {
        if (password == null) {
            throw new IllegalArgumentException("Password must not be null");
        }
        try {
            byte[] salt = loadAndValidateSalt();
            KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, KEY_LENGTH);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return Base64.getEncoder().encodeToString(keyBytes);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to derive key using PBKDF2WithHmacSHA256", e);
        }
    }

    private static byte[] loadAndValidateSalt() {
        if (!Files.exists(SALT_FILE_PATH) || !Files.isRegularFile(SALT_FILE_PATH)) {
            throw new IllegalStateException(
                    "Salt file is missing or not a regular file at: " + SALT_FILE_PATH
            );
        }
        try {
            byte[] salt = Files.readAllBytes(SALT_FILE_PATH);
            if (salt.length != SALT_LENGTH_BYTES) {
                throw new IllegalStateException(
                        "Invalid salt length at " + SALT_FILE_PATH + ": expected "
                                + SALT_LENGTH_BYTES + " bytes, got " + salt.length
                );
            }
            return salt;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read salt file at: " + SALT_FILE_PATH, e);
        }
    }

    @Override
    public String encrypt(String plainText, String secretKeyBase64) {
        if (plainText == null) {
            throw new IllegalArgumentException("Plaintext must not be null");
        }
        if (secretKeyBase64 == null || secretKeyBase64.isBlank()) {
            throw new IllegalArgumentException("Secret key must not be null or blank");
        }
        try {
            byte[] decodedKey = Base64.getDecoder().decode(secretKeyBase64);
            SecretKey key = new SecretKeySpec(decodedKey, KEY_ALGORITHM);

            byte[] iv = new byte[GCM_IV_LENGTH];
            SECURE_RANDOM.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, key, spec);

            byte[] cipherBytes = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            ByteBuffer buffer = ByteBuffer.allocate(iv.length + cipherBytes.length);
            buffer.put(iv);
            buffer.put(cipherBytes);

            return Base64.getEncoder().encodeToString(buffer.array());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 secret key", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
    }

    @Override
    public String decrypt(String cipherTextBase64, String secretKeyBase64) {
        if (cipherTextBase64 == null || cipherTextBase64.isBlank()) {
            throw new WrongPasswordException("Ciphertext is missing or blank");
        }
        if (secretKeyBase64 == null || secretKeyBase64.isBlank()) {
            throw new WrongPasswordException("Key is missing or blank");
        }
        try {
            byte[] decodedKey = Base64.getDecoder().decode(secretKeyBase64);
            SecretKey key = new SecretKeySpec(decodedKey, KEY_ALGORITHM);

            byte[] combined = Base64.getDecoder().decode(cipherTextBase64);
            int minPayloadLength = GCM_IV_LENGTH + GCM_TAG_LENGTH_BYTES;
            if (combined.length < minPayloadLength) {
                throw new WrongPasswordException(
                        "Ciphertext payload is truncated or missing GCM tag: expected at least "
                                + minPayloadLength + " bytes, got " + combined.length
                );
            }

            byte[] iv = new byte[GCM_IV_LENGTH];
            System.arraycopy(combined, 0, iv, 0, GCM_IV_LENGTH);

            byte[] cipherBytes = new byte[combined.length - GCM_IV_LENGTH];
            System.arraycopy(combined, GCM_IV_LENGTH, cipherBytes, 0, cipherBytes.length);

            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, spec);

            byte[] plainBytes = cipher.doFinal(cipherBytes);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (WrongPasswordException e) {
            throw e;
        } catch (AEADBadTagException e) {
            throw new WrongPasswordException("Authentication tag mismatch: wrong key or tampered data", e);
        } catch (IllegalArgumentException e) {
            throw new WrongPasswordException("Corrupted Base64 ciphertext or invalid key encoding", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM decryption failed due to cipher configuration", e);
        }
    }
}