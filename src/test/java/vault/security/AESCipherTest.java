package vault.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AESCipherTest {

    private static final int AES_256_KEY_BYTES = 32;

    private AESCipher cipher;
    private String primaryKeyBase64;
    private String secondaryKeyBase64;

    @BeforeEach
    void setUp() {
        cipher = new AESCipher();
        primaryKeyBase64 = generateKeyBase64(101L);
        secondaryKeyBase64 = generateKeyBase64(202L);
    }

    private static String generateKeyBase64(long seed) {
        SecureRandom random = new SecureRandom();
        random.setSeed(seed);
        byte[] keyBytes = new byte[AES_256_KEY_BYTES];
        random.nextBytes(keyBytes);
        return Base64.getEncoder().encodeToString(keyBytes);
    }

    @Test
    void encryptThenDecryptReturnsOriginalText() {
        String plainText = "top-secret-vault-entry-123!@#";

        String encrypted = cipher.encrypt(plainText, primaryKeyBase64);
        String decrypted = cipher.decrypt(encrypted, primaryKeyBase64);

        assertEquals(plainText, decrypted);
    }

    @Test
    void decryptWithDifferentKeyThrowsWrongPasswordException() {
        String encrypted = cipher.encrypt("shared-secret", primaryKeyBase64);

        assertThrows(
                WrongPasswordException.class,
                () -> cipher.decrypt(encrypted, secondaryKeyBase64)
        );
    }

    @Test
    void singleFlippedByteInCiphertextThrowsWrongPasswordException() {
        String encrypted = cipher.encrypt("integrity-check-payload", primaryKeyBase64);
        byte[] rawBytes = Base64.getDecoder().decode(encrypted);
        rawBytes[rawBytes.length - 1] ^= 0x01;
        String tamperedBase64 = Base64.getEncoder().encodeToString(rawBytes);

        assertThrows(
                WrongPasswordException.class,
                () -> cipher.decrypt(tamperedBase64, primaryKeyBase64)
        );
    }

    @Test
    void truncatedPayloadThrowsWrongPasswordException() {
        String encrypted = cipher.encrypt("short-or-truncated-data", primaryKeyBase64);
        byte[] rawBytes = Base64.getDecoder().decode(encrypted);
        byte[] truncatedBytes = new byte[10];
        System.arraycopy(rawBytes, 0, truncatedBytes, 0, truncatedBytes.length);
        String truncatedBase64 = Base64.getEncoder().encodeToString(truncatedBytes);

        assertThrows(
                WrongPasswordException.class,
                () -> cipher.decrypt(truncatedBase64, primaryKeyBase64)
        );
    }

    @Test
    void encryptNullPlainTextThrowsIllegalArgumentException() {
        assertThrows(
                IllegalArgumentException.class,
                () -> cipher.encrypt(null, primaryKeyBase64)
        );
    }

    @Test
    void encryptNullKeyThrowsIllegalArgumentException() {
        assertThrows(
                IllegalArgumentException.class,
                () -> cipher.encrypt("sample-secret", null)
        );
    }

    @Test
    void encryptingSameTextTwiceProducesDifferentCiphertexts() {
        String plainText = "repeated-plaintext";

        String firstCiphertext = cipher.encrypt(plainText, primaryKeyBase64);
        String secondCiphertext = cipher.encrypt(plainText, primaryKeyBase64);

        assertNotEquals(firstCiphertext, secondCiphertext);
    }
}