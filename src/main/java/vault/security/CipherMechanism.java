package vault.security;

public interface CipherMechanism {

    String encrypt(String plainText, String secretKeyBase64);

    String decrypt(String cipherTextBase64, String secretKeyBase64);
}