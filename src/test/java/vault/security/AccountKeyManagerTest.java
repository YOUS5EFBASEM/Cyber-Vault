package vault.security;

import org.junit.jupiter.api.Test;

import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins the per-account key material: a private key that only its own login password can open,
 * data keys wrapped for one account at a time, and key material that can be re-protected after a
 * password change without changing the key pair.
 */
class AccountKeyManagerTest {

    private static final String PASSWORD = "correct horse 1";
    private static final String OTHER_PASSWORD = "another pass 2";
    private static final CipherMechanism CIPHER = new AESCipher();

    @Test
    void dataKeyWrappedForItsOwnAccountOpensAgain() {
        AccountKeyManager account = AccountKeyManager.createNew(PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();

        String wrapped = account.wrapDataKeyForSelf(dataKey);

        assertArrayEquals(dataKey, account.unwrapDataKey(wrapped));
    }

    @Test
    void storedKeyMaterialReopensWithTheSamePassword() {
        AccountKeyManager created = AccountKeyManager.createNew(PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();
        String wrapped = created.wrapDataKeyForSelf(dataKey);

        AccountKeyManager reopened = AccountKeyManager.unlock(
                PASSWORD, created.getKeySaltBase64(), created.getPublicKeyBase64(), created.getWrappedPrivateKeyBase64());

        assertTrue(reopened.isUnlocked());
        assertEquals(created.getPublicKeyBase64(), reopened.getPublicKeyBase64());
        assertArrayEquals(dataKey, reopened.unwrapDataKey(wrapped), "a key wrapped before re-opening must still open");
    }

    @Test
    void wrongPasswordCannotOpenStoredKeyMaterial() {
        AccountKeyManager created = AccountKeyManager.createNew(PASSWORD);

        assertThrows(WrongPasswordException.class, () -> AccountKeyManager.unlock(
                OTHER_PASSWORD, created.getKeySaltBase64(), created.getPublicKeyBase64(),
                created.getWrappedPrivateKeyBase64()));
    }

    @Test
    void storedBlobIsNotAUsablePrivateKeyOnItsOwn() {
        AccountKeyManager created = AccountKeyManager.createNew(PASSWORD);
        byte[] stored = Base64.getDecoder().decode(created.getWrappedPrivateKeyBase64());

        assertThrows(Exception.class, () -> KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(stored)));
        assertNotEquals(created.getPublicKeyBase64(), created.getWrappedPrivateKeyBase64());
    }

    @Test
    void lockingDropsThePrivateKeyAndUnlockingRestoresIt() {
        AccountKeyManager account = AccountKeyManager.createNew(PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();
        String wrapped = account.wrapDataKeyForSelf(dataKey);

        account.lock();

        assertFalse(account.isUnlocked());
        assertThrows(IllegalStateException.class, () -> account.unwrapDataKey(wrapped));
        assertFalse(account.unlockWith(OTHER_PASSWORD), "the wrong password must not unlock the key");
        assertTrue(account.unlockWith(PASSWORD));
        assertArrayEquals(dataKey, account.unwrapDataKey(wrapped));
    }

    @Test
    void keyWrappedForAnotherAccountCannotBeOpenedByTheAuthor() {
        AccountKeyManager author = AccountKeyManager.createNew(PASSWORD);
        AccountKeyManager employee = AccountKeyManager.createNew(OTHER_PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();

        String wrappedForEmployee = AccountKeyManager.wrapDataKeyForRecipient(employee.getPublicKeyBase64(), dataKey);

        assertArrayEquals(dataKey, employee.unwrapDataKey(wrappedForEmployee));
        assertThrows(WrongPasswordException.class, () -> author.unwrapDataKey(wrappedForEmployee),
                "a key wrapped for somebody else must not open with this account");
    }

    @Test
    void oneEntrysKeyDoesNotOpenAnotherEntry() {
        AccountKeyManager account = AccountKeyManager.createNew(PASSWORD);
        String firstKey = AccountKeyManager.encodeKey(account.unwrapDataKey(
                account.wrapDataKeyForSelf(AccountKeyManager.newDataKey())));
        byte[] secondDataKey = AccountKeyManager.newDataKey();
        String secondKey = AccountKeyManager.encodeKey(secondDataKey);

        String ciphertext = CIPHER.encrypt("portal-user", firstKey);

        assertEquals("portal-user", CIPHER.decrypt(ciphertext, firstKey));
        assertThrows(WrongPasswordException.class, () -> CIPHER.decrypt(ciphertext, secondKey));
    }

    @Test
    void twoAccountsNeverShareKeyMaterial() {
        AccountKeyManager first = AccountKeyManager.createNew(PASSWORD);
        AccountKeyManager second = AccountKeyManager.createNew(PASSWORD);

        assertNotEquals(first.getKeySaltBase64(), second.getKeySaltBase64());
        assertNotEquals(first.getPublicKeyBase64(), second.getPublicKeyBase64());
        assertNotEquals(first.getWrappedPrivateKeyBase64(), second.getWrappedPrivateKeyBase64());
    }

    @Test
    void rewrappingForANewPasswordKeepsTheSameKeyPairAndRetiresTheOldPassword() {
        AccountKeyManager account = AccountKeyManager.createNew(PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();
        String wrappedBefore = account.wrapDataKeyForSelf(dataKey);

        String rewrapped = account.rewrapForPassword(OTHER_PASSWORD);
        account.applyRewrappedPrivateKey(rewrapped);

        assertEquals(rewrapped, account.getWrappedPrivateKeyBase64());
        AccountKeyManager afterChange = AccountKeyManager.unlock(
                OTHER_PASSWORD, account.getKeySaltBase64(), account.getPublicKeyBase64(), rewrapped);
        assertEquals(account.getPublicKeyBase64(), afterChange.getPublicKeyBase64());
        assertArrayEquals(dataKey, afterChange.unwrapDataKey(wrappedBefore),
                "entries wrapped before the password change must still open");

        assertThrows(WrongPasswordException.class, () -> AccountKeyManager.unlock(
                PASSWORD, account.getKeySaltBase64(), account.getPublicKeyBase64(), rewrapped),
                "the old password must no longer open the key material");
    }

    @Test
    void dataKeysAreRandomPerEntry() {
        byte[] first = AccountKeyManager.newDataKey();
        byte[] second = AccountKeyManager.newDataKey();

        assertFalse(Arrays.equals(first, second));
        assertEquals(32, first.length);
    }
}
