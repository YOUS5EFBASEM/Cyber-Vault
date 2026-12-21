package vault.client;

import vault.client.ApiClient.ApiException;
import vault.security.AESCipher;
import vault.security.AccountKeyManager;
import vault.security.CipherMechanism;

import java.util.ArrayList;
import java.util.List;

/**
 * Moves an account onto its own personal vault key.
 *
 * <p>Personal entries used to be encrypted with a key made from the password and a salt file kept
 * on one machine. That meant a password change had to re-encrypt every entry, and the entries did
 * not follow the account to another computer. Now each account owns a random personal vault key,
 * stored with the account and protected by the password, exactly like the account key pair.
 *
 * <p>This class does the one-time move, and it is built to be interrupted safely:
 * <ul>
 *   <li>the new key is stored with the account <em>before</em> any entry is touched, so a key is
 *       never lost while entries are already under it;</li>
 *   <li>each entry is rewritten in one call, so the entry itself is the progress marker: an entry
 *       already moved no longer opens with the old key and is simply skipped next time;</li>
 *   <li>if an entry cannot be decrypted or cannot be written, the move stops there and leaves that
 *       entry readable under the old key rather than half-written.</li>
 * </ul>
 *
 * <p>On a second computer the old key cannot be rebuilt (its salt file is not there), so entries
 * that were never moved stay unreadable there until they are moved on the computer that has that
 * file. Entries already moved open anywhere, because the vault key travels with the account.
 */
public final class PersonalVaultMigration {

    private static final String PERSONAL_ENTRY_SEPARATOR = ";;";
    private static final String PERSONAL_FIELD_SEPARATOR = ";";

    private PersonalVaultMigration() {
    }

    /** What happened, in terms the app can show without jargon. */
    public static final class Outcome {
        private final String vaultKeyBase64;
        private final int moved;
        private final int left;
        private final String problem;

        private Outcome(String vaultKeyBase64, int moved, int left, String problem) {
            this.vaultKeyBase64 = vaultKeyBase64;
            this.moved = moved;
            this.left = left;
            this.problem = problem;
        }

        /** The personal vault key to encrypt new entries with, or null when there is none. */
        public String getVaultKeyBase64() {
            return vaultKeyBase64;
        }

        public int getMoved() {
            return moved;
        }

        public int getLeft() {
            return left;
        }

        /** A plain sentence when something could not be finished, otherwise null. */
        public String getProblem() {
            return problem;
        }
    }

    /**
     * Makes sure the account has a personal vault key and moves any entry still under the old
     * password key onto it.
     *
     * @param legacyKeyBase64 the old password-derived key, or null when this computer cannot rebuild
     *                        it (for example a second machine without the old salt file)
     */
    public static Outcome ensureVaultKey(ApiClient api, String userId, String password,
                                         AccountKeyManager accountKeys, CipherMechanism cipher,
                                         String legacyKeyBase64) {
        if (api == null || accountKeys == null || !accountKeys.isUnlocked()) {
            return new Outcome(null, 0, 0, null);
        }

        String vaultKey = accountKeys.getPersonalVaultKeyBase64();
        if (vaultKey == null) {
            // No vault key yet: store one with the account before touching any entry.
            String freshKey = AccountKeyManager.newPersonalVaultKey();
            String wrapped;
            try {
                wrapped = AccountKeyManager.wrapPersonalVaultKey(freshKey, password, accountKeys.getKeySaltBase64());
            } catch (RuntimeException e) {
                return new Outcome(null, 0, 0,
                        "Your personal passwords could not be moved to the new key, so nothing was changed.");
            }
            try {
                String reply = api.request("SET_MY_VAULT_KEY," + wrapped);
                if (!reply.startsWith("SUCCESS")) {
                    return new Outcome(null, 0, 0,
                            "Your personal passwords could not be moved to the new key, so nothing was changed.");
                }
            } catch (ApiException e) {
                return new Outcome(null, 0, 0,
                        "Your personal passwords could not be moved to the new key, so nothing was changed.");
            }
            accountKeys.adoptPersonalVaultKey(freshKey, wrapped);
            vaultKey = freshKey;
        }

        if (legacyKeyBase64 == null) {
            return new Outcome(vaultKey, 0, 0, null);
        }

        int[] counts;
        try {
            counts = moveEntries(api, userId, cipher, vaultKey, legacyKeyBase64);
        } catch (ApiException e) {
            return new Outcome(vaultKey, 0, 0,
                    "Some of your personal passwords could not be moved to the new key yet. "
                            + "They still open, and the move continues next time you sign in.");
        }
        if (counts[1] > 0) {
            return new Outcome(vaultKey, counts[0], counts[1],
                    "Some of your personal passwords could not be moved to the new key yet. "
                            + "They still open, and the move continues next time you sign in.");
        }
        return new Outcome(vaultKey, counts[0], 0, null);
    }

    /**
     * @return {moved, left}; stops at the first entry it cannot read or write, leaving it as it was
     */
    private static int[] moveEntries(ApiClient api, String userId, CipherMechanism cipher,
                                     String vaultKeyBase64, String legacyKeyBase64) throws ApiException {
        String response = api.request("GET_ALL_PERS," + userId);
        if (!response.startsWith("ALL_PERS,")) {
            return new int[]{0, 0};
        }
        String raw = response.substring("ALL_PERS,".length());
        if (raw.isBlank()) {
            return new int[]{0, 0};
        }

        List<String[]> pending = new ArrayList<>();
        for (String item : raw.split(PERSONAL_ENTRY_SEPARATOR)) {
            if (item.isBlank()) {
                continue;
            }
            String[] fields = item.split(PERSONAL_FIELD_SEPARATOR, -1);
            if (fields.length < 3) {
                continue;
            }
            if (opensWith(cipher, fields[1], fields[2], vaultKeyBase64)) {
                continue;
            }
            pending.add(fields);
        }

        int moved = 0;
        for (String[] entry : pending) {
            String plainUser;
            String plainPass;
            try {
                plainUser = cipher.decrypt(entry[1], legacyKeyBase64);
                plainPass = cipher.decrypt(entry[2], legacyKeyBase64);
            } catch (RuntimeException notOurs) {
                // Neither key opens it; leave it exactly as it is.
                return new int[]{moved, pending.size() - moved};
            }
            String encUser = cipher.encrypt(plainUser, vaultKeyBase64);
            String encPass = cipher.encrypt(plainPass, vaultKeyBase64);
            String saved = api.request("SAVE_PERS," + userId + "," + entry[0] + "," + encUser + "," + encPass);
            if (!saved.startsWith("SUCCESS") && !saved.startsWith("UPDATED")) {
                return new int[]{moved, pending.size() - moved};
            }
            moved++;
        }
        return new int[]{moved, 0};
    }

    private static boolean opensWith(CipherMechanism cipher, String encUser, String encPass, String keyBase64) {
        try {
            cipher.decrypt(encUser, keyBase64);
            cipher.decrypt(encPass, keyBase64);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * The old password-derived key, or null when this computer cannot rebuild it.
     *
     * <p>A missing salt file is not an error here: it means this is not the computer the old
     * entries were written on.
     */
    public static String legacyKeyOrNull(String password) {
        try {
            return AESCipher.deriveKey(password);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
