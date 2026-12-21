package vault.security;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Per-account key material for the shared company vault.
 *
 * <p>Every account owns an RSA key pair. The public key is stored in the clear next to the
 * account; the private key is only ever stored encrypted (AES-GCM) under a key derived from the
 * login password with PBKDF2-HMAC-SHA256 and a per-account salt that travels with the account.
 * The server never receives the private key in a usable form, and it never receives the password.
 *
 * <p>Company entries are encrypted with their own random data key. That data key is wrapped
 * (RSA-OAEP with SHA-256) once per person who may read the entry: for the author, and again for
 * every employee an admin grants access to. Losing a wrapped key means losing access to that one
 * entry, nothing else.
 *
 * <p>The unwrapped private key is held in memory only while the vault is unlocked. {@link #lock()}
 * drops it, and the wrapped blob that stays behind is useless without the login password.
 */
public final class AccountKeyManager {

    private static final String RSA_ALGORITHM = "RSA";
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
    );
    private static final int RSA_KEY_BITS = 2048;
    private static final int KEY_SALT_BYTES = 16;
    private static final int WRAP_ITERATIONS = 210_000;
    private static final int WRAP_KEY_BITS = 256;
    private static final int DATA_KEY_BYTES = 32;
    /** The personal vault key is a plain AES-256 key, the same size as a company entry key. */
    private static final int PERSONAL_VAULT_KEY_BYTES = 32;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final CipherMechanism PRIVATE_KEY_CIPHER = new AESCipher();

    private final String keySaltBase64;
    private final String publicKeyBase64;
    private final PublicKey publicKey;

    private String wrappedPrivateKeyBase64;
    private PrivateKey privateKey;
    private String wrappedPersonalVaultKeyBase64;
    private String personalVaultKeyBase64;

    private AccountKeyManager(String keySaltBase64, String publicKeyBase64, PublicKey publicKey,
                              String wrappedPrivateKeyBase64, PrivateKey privateKey,
                              String wrappedPersonalVaultKeyBase64, String personalVaultKeyBase64) {
        this.keySaltBase64 = keySaltBase64;
        this.publicKeyBase64 = publicKeyBase64;
        this.publicKey = publicKey;
        this.wrappedPrivateKeyBase64 = wrappedPrivateKeyBase64;
        this.privateKey = privateKey;
        this.wrappedPersonalVaultKeyBase64 = wrappedPersonalVaultKeyBase64;
        this.personalVaultKeyBase64 = personalVaultKeyBase64;
    }

    /**
     * Builds a brand new account key pair and protects the private key with the given password.
     * The caller registers the three base64 values on the server exactly once.
     */
    public static AccountKeyManager createNew(String password) {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(RSA_ALGORITHM);
            generator.initialize(RSA_KEY_BITS);
            KeyPair pair = generator.generateKeyPair();

            byte[] salt = new byte[KEY_SALT_BYTES];
            SECURE_RANDOM.nextBytes(salt);
            String saltBase64 = Base64.getEncoder().encodeToString(salt);

            String publicKeyBase64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
            String wrapKey = deriveWrapKey(password, saltBase64);
            String wrapped = wrapPrivateKey(pair.getPrivate(), wrapKey);

            // The personal vault key is random, so it does not change when the password does: a
            // password change only re-wraps it, and no entry has to be touched.
            byte[] vaultKey = new byte[PERSONAL_VAULT_KEY_BYTES];
            SECURE_RANDOM.nextBytes(vaultKey);
            String personalVaultKeyBase64 = Base64.getEncoder().encodeToString(vaultKey);
            String wrappedVaultKey = PRIVATE_KEY_CIPHER.encrypt(personalVaultKeyBase64, wrapKey);

            return new AccountKeyManager(saltBase64, publicKeyBase64, pair.getPublic(), wrapped, pair.getPrivate(),
                    wrappedVaultKey, personalVaultKeyBase64);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not create the account key pair", e);
        }
    }

    /**
     * Re-opens stored key material with the login password.
     *
     * @throws WrongPasswordException when the stored private key cannot be unlocked with this password
     */
    public static AccountKeyManager unlock(String password, String keySaltBase64,
                                           String publicKeyBase64, String wrappedPrivateKeyBase64) {
        return unlock(password, keySaltBase64, publicKeyBase64, wrappedPrivateKeyBase64, null);
    }

    /**
     * Re-opens stored key material with the login password, including the personal vault key when
     * the account has one.
     *
     * @throws WrongPasswordException when the stored material cannot be unlocked with this password
     */
    public static AccountKeyManager unlock(String password, String keySaltBase64,
                                           String publicKeyBase64, String wrappedPrivateKeyBase64,
                                           String wrappedPersonalVaultKeyBase64) {
        requireBase64(keySaltBase64, "account key salt");
        requireBase64(publicKeyBase64, "account public key");
        requireBase64(wrappedPrivateKeyBase64, "wrapped account private key");

        PublicKey publicKey = parsePublicKey(publicKeyBase64);
        String wrapKey = deriveWrapKey(password, keySaltBase64);
        String encodedPrivateKey = PRIVATE_KEY_CIPHER.decrypt(wrappedPrivateKeyBase64, wrapKey);
        PrivateKey privateKey = parsePrivateKey(encodedPrivateKey);
        String personalVaultKey = null;
        String storedWrappedVaultKey = wrappedPersonalVaultKeyBase64;
        if (storedWrappedVaultKey != null && !storedWrappedVaultKey.isBlank()) {
            requireBase64(storedWrappedVaultKey, "wrapped personal vault key");
            personalVaultKey = PRIVATE_KEY_CIPHER.decrypt(storedWrappedVaultKey, wrapKey);
        } else {
            storedWrappedVaultKey = null;
        }
        return new AccountKeyManager(keySaltBase64, publicKeyBase64, publicKey, wrappedPrivateKeyBase64, privateKey,
                storedWrappedVaultKey, personalVaultKey);
    }

    /**
     * Key material whose stored private key could not be unlocked. The vault still opens for
     * personal entries; company entries stay closed until the key is unlocked again.
     */
    public static AccountKeyManager locked(String keySaltBase64, String publicKeyBase64,
                                           String wrappedPrivateKeyBase64) {
        return locked(keySaltBase64, publicKeyBase64, wrappedPrivateKeyBase64, null);
    }

    public static AccountKeyManager locked(String keySaltBase64, String publicKeyBase64,
                                           String wrappedPrivateKeyBase64, String wrappedPersonalVaultKeyBase64) {
        requireBase64(keySaltBase64, "account key salt");
        requireBase64(publicKeyBase64, "account public key");
        requireBase64(wrappedPrivateKeyBase64, "wrapped account private key");
        return new AccountKeyManager(keySaltBase64, publicKeyBase64, parsePublicKey(publicKeyBase64),
                wrappedPrivateKeyBase64, null,
                wrappedPersonalVaultKeyBase64 == null || wrappedPersonalVaultKeyBase64.isBlank()
                        ? null : wrappedPersonalVaultKeyBase64,
                null);
    }

    public String getKeySaltBase64() {
        return keySaltBase64;
    }

    public String getPublicKeyBase64() {
        return publicKeyBase64;
    }

    public String getWrappedPrivateKeyBase64() {
        return wrappedPrivateKeyBase64;
    }

    public boolean isUnlocked() {
        return privateKey != null;
    }

    /** The wrapped personal vault key, or null for an account that has not been given one yet. */
    public String getWrappedPersonalVaultKeyBase64() {
        return wrappedPersonalVaultKeyBase64;
    }

    /**
     * The personal vault key itself, base64. Null when it is not unlocked, which is also the case
     * for an account that still keeps its personal entries under the old password key.
     */
    public String getPersonalVaultKeyBase64() {
        return personalVaultKeyBase64;
    }

    public boolean hasPersonalVaultKey() {
        return wrappedPersonalVaultKeyBase64 != null && personalVaultKeyBase64 != null;
    }

    /** Drops the unwrapped keys from memory. The stored ciphertext stays. */
    public void lock() {
        this.privateKey = null;
        this.personalVaultKeyBase64 = null;
    }

    /** Re-opens the stored keys with a password. Returns false when the password does not fit. */
    public boolean unlockWith(String password) {
        if (password == null || password.isEmpty()) {
            return false;
        }
        try {
            String wrapKey = deriveWrapKey(password, keySaltBase64);
            String encodedPrivateKey = PRIVATE_KEY_CIPHER.decrypt(wrappedPrivateKeyBase64, wrapKey);
            this.privateKey = parsePrivateKey(encodedPrivateKey);
            if (wrappedPersonalVaultKeyBase64 != null) {
                this.personalVaultKeyBase64 = PRIVATE_KEY_CIPHER.decrypt(wrappedPersonalVaultKeyBase64, wrapKey);
            }
            return true;
        } catch (WrongPasswordException e) {
            this.privateKey = null;
            this.personalVaultKeyBase64 = null;
            return false;
        }
    }

    /**
     * Re-protects the same private key with a new password after a password change, so that
     * existing grants keep working. Requires an unlocked manager.
     */
    public String rewrapForPassword(String newPassword) {
        PrivateKey key = requirePrivateKey();
        return wrapPrivateKey(key, deriveWrapKey(newPassword, keySaltBase64));
    }

    /** Keeps the freshly re-wrapped blob after the server accepted a password change. */
    public void applyRewrappedPrivateKey(String newWrappedPrivateKeyBase64) {
        requireBase64(newWrappedPrivateKeyBase64, "wrapped account private key");
        this.wrappedPrivateKeyBase64 = newWrappedPrivateKeyBase64;
    }

    /**
     * Re-protects the same personal vault key with a new password. The key itself does not change,
     * so every personal entry stays readable without being touched.
     */
    public String rewrapPersonalVaultKeyForPassword(String newPassword) {
        if (wrappedPersonalVaultKeyBase64 == null) {
            return null;
        }
        if (personalVaultKeyBase64 == null) {
            throw new IllegalStateException("The personal vault key is locked");
        }
        return PRIVATE_KEY_CIPHER.encrypt(personalVaultKeyBase64, deriveWrapKey(newPassword, keySaltBase64));
    }

    /** Keeps the freshly re-wrapped personal vault key after the server accepted a password change. */
    public void applyRewrappedPersonalVaultKey(String newWrappedVaultKeyBase64) {
        if (newWrappedVaultKeyBase64 == null || newWrappedVaultKeyBase64.isBlank()) {
            return;
        }
        requireBase64(newWrappedVaultKeyBase64, "wrapped personal vault key");
        this.wrappedPersonalVaultKeyBase64 = newWrappedVaultKeyBase64;
    }

    /**
     * Adopts a freshly made personal vault key for an account that never had one, after its old
     * entries have been moved over.
     */
    public void adoptPersonalVaultKey(String vaultKeyBase64, String wrappedVaultKeyBase64) {
        requireBase64(vaultKeyBase64, "personal vault key");
        requireBase64(wrappedVaultKeyBase64, "wrapped personal vault key");
        this.personalVaultKeyBase64 = vaultKeyBase64;
        this.wrappedPersonalVaultKeyBase64 = wrappedVaultKeyBase64;
    }

    /** Wraps a company entry data key for this account. */
    public String wrapDataKeyForSelf(byte[] dataKey) {
        requirePrivateKey();
        return wrapDataKey(publicKey, dataKey);
    }

    /** Unwraps a company entry data key that was wrapped for this account. */
    public byte[] unwrapDataKey(String wrappedDataKeyBase64) {
        PrivateKey key = requirePrivateKey();
        requireBase64(wrappedDataKeyBase64, "wrapped entry key");
        try {
            Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
            cipher.init(Cipher.UNWRAP_MODE, key, OAEP_SHA256);
            byte[] wrapped = Base64.getDecoder().decode(wrappedDataKeyBase64);
            SecretKey unwrapped = (SecretKey) cipher.unwrap(wrapped, "AES", Cipher.SECRET_KEY);
            byte[] dataKey = unwrapped.getEncoded();
            if (dataKey == null || dataKey.length != DATA_KEY_BYTES) {
                throw new WrongPasswordException("The entry key has an unexpected length");
            }
            return dataKey;
        } catch (WrongPasswordException e) {
            throw e;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new WrongPasswordException("This entry key was not wrapped for this account", e);
        }
    }

    /** Wraps a company entry data key for somebody else's public key. */
    public static String wrapDataKeyForRecipient(String recipientPublicKeyBase64, byte[] dataKey) {
        requireBase64(recipientPublicKeyBase64, "recipient public key");
        return wrapDataKey(parsePublicKey(recipientPublicKeyBase64), dataKey);
    }

    /** A fresh random personal vault key, base64. */
    public static String newPersonalVaultKey() {
        byte[] vaultKey = new byte[PERSONAL_VAULT_KEY_BYTES];
        SECURE_RANDOM.nextBytes(vaultKey);
        return Base64.getEncoder().encodeToString(vaultKey);
    }

    /** Protects a personal vault key with a password, the same way the stored keys are protected. */
    public static String wrapPersonalVaultKey(String personalVaultKeyBase64, String password, String keySaltBase64) {
        requireBase64(personalVaultKeyBase64, "personal vault key");
        return PRIVATE_KEY_CIPHER.encrypt(personalVaultKeyBase64, deriveWrapKey(password, keySaltBase64));
    }

    /** A fresh random AES-256 key for one company entry. */
    public static byte[] newDataKey() {
        byte[] dataKey = new byte[DATA_KEY_BYTES];
        SECURE_RANDOM.nextBytes(dataKey);
        return dataKey;
    }

    /** Base64 form of a data key, the shape the existing AES cipher expects. */
    public static String encodeKey(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length == 0) {
            throw new IllegalArgumentException("Key bytes must not be empty");
        }
        return Base64.getEncoder().encodeToString(keyBytes);
    }

    static String deriveWrapKey(String password, String saltBase64) {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        byte[] salt = decodeBase64(saltBase64, "account key salt");
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, WRAP_ITERATIONS, WRAP_KEY_BITS);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            try {
                return Base64.getEncoder().encodeToString(keyBytes);
            } finally {
                Arrays.fill(keyBytes, (byte) 0);
                spec.clearPassword();
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not derive the account key protection key", e);
        }
    }

    private static String wrapPrivateKey(PrivateKey privateKey, String wrapKeyBase64) {
        String encoded = Base64.getEncoder().encodeToString(privateKey.getEncoded());
        return PRIVATE_KEY_CIPHER.encrypt(encoded, wrapKeyBase64);
    }

    private static String wrapDataKey(PublicKey recipient, byte[] dataKey) {
        if (dataKey == null || dataKey.length != DATA_KEY_BYTES) {
            throw new IllegalArgumentException("A company entry key must be " + DATA_KEY_BYTES + " bytes");
        }
        try {
            Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
            cipher.init(Cipher.WRAP_MODE, recipient, OAEP_SHA256);
            byte[] wrapped = cipher.wrap(new SecretKeySpec(dataKey, "AES"));
            return Base64.getEncoder().encodeToString(wrapped);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not wrap the entry key", e);
        }
    }

    private PrivateKey requirePrivateKey() {
        if (privateKey == null) {
            throw new IllegalStateException("The account key is locked");
        }
        return privateKey;
    }

    private static PublicKey parsePublicKey(String publicKeyBase64) {
        try {
            byte[] encoded = Base64.getDecoder().decode(publicKeyBase64);
            return KeyFactory.getInstance(RSA_ALGORITHM).generatePublic(new X509EncodedKeySpec(encoded));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("Stored public key is not usable", e);
        }
    }

    private static PrivateKey parsePrivateKey(String encodedPrivateKeyBase64) {
        try {
            byte[] encoded = Base64.getDecoder().decode(encodedPrivateKeyBase64);
            return KeyFactory.getInstance(RSA_ALGORITHM).generatePrivate(new PKCS8EncodedKeySpec(encoded));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new WrongPasswordException("Stored account private key is not usable", e);
        }
    }

    private static byte[] decodeBase64(String value, String what) {
        requireBase64(value, what);
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("The " + what + " is not valid base64", e);
        }
    }

    private static void requireBase64(String value, String what) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("The " + what + " is missing");
        }
    }
}
