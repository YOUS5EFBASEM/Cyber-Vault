package vault.client;

import vault.client.ApiClient.ApiException;
import vault.security.AccountKeyManager;
import vault.security.CipherMechanism;
import vault.security.WrongPasswordException;

import java.util.Arrays;

/**
 * The shared company vault as the client sees it: open an entry, save one, share one.
 *
 * <p>Everything here works on ciphertext and wrapped keys. The plaintext only exists in this
 * process while a screen is showing it, and every message that leaves this class is written in
 * plain language for the person using the app.
 *
 * <p>Kept free of JavaFX so the whole flow can be exercised headlessly against a real server.
 */
public final class CompanyVaultClient {

    private static final String ENTRY_FORMAT_V2 = "v2";
    private static final String LEGACY_FORMAT = "legacy";

    private static final String LOCKED_MESSAGE =
            "Your secure key is locked, so shared passwords can't be opened right now. "
                    + "Sign out and sign in again.";
    private static final String LEGACY_MESSAGE =
            "This shared password was saved by an older version of the app, so it can't be opened. "
                    + "Only passwords saved from now on can be shared.";
    private static final String NO_ENTRY_KEY_MESSAGE =
            "This password's key has not been shared with you. Ask an admin for access.";

    private CompanyVaultClient() {
    }

    /** A password that was successfully opened. */
    public static final class Entry {
        private final String username;
        private final String password;

        private Entry(String username, String password) {
            this.username = username;
            this.password = password;
        }

        public String getUsername() {
            return username;
        }

        public String getPassword() {
            return password;
        }
    }

    /** The outcome of one shared-vault action, ready to show as it is. */
    public static final class Result {
        private final boolean ok;
        private final String title;
        private final String message;
        private final Entry entry;

        private Result(boolean ok, String title, String message, Entry entry) {
            this.ok = ok;
            this.title = title;
            this.message = message;
            this.entry = entry;
        }

        private static Result success(String message) {
            return new Result(true, "Success", message, null);
        }

        private static Result success(String message, Entry entry) {
            return new Result(true, "Success", message, entry);
        }

        private static Result failure(String title, String message) {
            return new Result(false, title, message, null);
        }

        public boolean isOk() {
            return ok;
        }

        public String getTitle() {
            return title;
        }

        public String getMessage() {
            return message;
        }

        public Entry getEntry() {
            return entry;
        }
    }

    /** Opens one shared entry, unwrapping its key for the signed-in account. */
    public static Result open(ApiClient api, String callerId, String departmentId,
                              AccountKeyManager accountKeys, CipherMechanism cipher,
                              String website) throws ApiException {
        if (accountKeys == null || !accountKeys.isUnlocked()) {
            return Result.failure("Secure Key Locked", LOCKED_MESSAGE);
        }

        String response = api.request("GET_COMP," + callerId + "," + department(departmentId) + "," + website);
        if (!response.startsWith("FOUND,")) {
            return Result.failure("Not Found", "No shared password for this website is available to you.");
        }

        String[] parts = response.split(",", -1);
        String encUser = parts.length > 1 ? parts[1] : "";
        String encPass = parts.length > 2 ? parts[2] : "";
        String entryFormat = parts.length > 3 ? parts[3].trim() : "";
        String wrappedEntryKey = parts.length > 4 ? parts[4].trim() : "";

        if (entryFormat.isEmpty() || LEGACY_FORMAT.equalsIgnoreCase(entryFormat)) {
            return Result.failure("Can't Open This Entry", LEGACY_MESSAGE);
        }
        if (wrappedEntryKey.isEmpty()) {
            return Result.failure("Not Shared With You", NO_ENTRY_KEY_MESSAGE);
        }

        String entryKey;
        try {
            entryKey = AccountKeyManager.encodeKey(accountKeys.unwrapDataKey(wrappedEntryKey));
        } catch (WrongPasswordException e) {
            return Result.failure("Unlock Failed",
                    "This password's key was not made for your account, so it can't be opened.");
        }
        try {
            return Result.success("Password opened.",
                    new Entry(cipher.decrypt(encUser, entryKey), cipher.decrypt(encPass, entryKey)));
        } catch (WrongPasswordException e) {
            return Result.failure("Unlock Failed", "This entry could not be opened.");
        }
    }

    /**
     * Saves an entry in the shared space. A new entry gets its own random data key; an existing
     * one keeps the key it already has, so everyone granted access keeps working.
     */
    public static Result save(ApiClient api, String callerId, String departmentId,
                              AccountKeyManager accountKeys, CipherMechanism cipher,
                              String website, String username, String password) throws ApiException {
        if (accountKeys == null || !accountKeys.isUnlocked()) {
            return Result.failure("Secure Key Locked", LOCKED_MESSAGE);
        }

        String existing = api.request("GET_COMP," + callerId + "," + department(departmentId) + "," + website);
        boolean isUpdate = existing.startsWith("FOUND,");
        byte[] dataKey;
        if (isUpdate) {
            String[] parts = existing.split(",", -1);
            String entryFormat = parts.length > 3 ? parts[3].trim() : "";
            String wrappedEntryKey = parts.length > 4 ? parts[4].trim() : "";
            if (entryFormat.isEmpty() || LEGACY_FORMAT.equalsIgnoreCase(entryFormat)) {
                return Result.failure("Can't Change This Entry",
                        "A shared password with this name was saved by an older version of the app and can't be "
                                + "changed. Use a different name.");
            }
            if (wrappedEntryKey.isEmpty()) {
                return Result.failure("Not Shared With You",
                        "This password's key has not been shared with you, so you can't change it.");
            }
            try {
                dataKey = accountKeys.unwrapDataKey(wrappedEntryKey);
            } catch (WrongPasswordException e) {
                return Result.failure("Unlock Failed",
                        "This password's key was not made for your account, so it can't be changed.");
            }
        } else {
            dataKey = AccountKeyManager.newDataKey();
        }

        String entryKey = AccountKeyManager.encodeKey(dataKey);
        String encUser = cipher.encrypt(username, entryKey);
        String encPass = cipher.encrypt(password, entryKey);
        String reply;
        if (isUpdate) {
            reply = api.request("UPDATE_COMP," + callerId + "," + website + "," + encUser + "," + encPass);
        } else {
            String wrappedForSelf = accountKeys.wrapDataKeyForSelf(dataKey);
            reply = api.request("SAVE_COMP_V2," + callerId + "," + website + "," + encUser + "," + encPass
                    + "," + wrappedForSelf);
        }
        Arrays.fill(dataKey, (byte) 0);

        if (reply.startsWith("SUCCESS")) {
            return Result.success(isUpdate ? "Shared password updated." : "Shared password saved.");
        }
        return Result.failure("Not Saved", describeSaveFailure(reply, isUpdate));
    }

    /** Shares an existing entry with one employee by wrapping its data key for that account. */
    public static Result grant(ApiClient api, String callerId, String departmentId,
                               AccountKeyManager accountKeys, String employeeId, String website)
            throws ApiException {
        if (accountKeys == null || !accountKeys.isUnlocked()) {
            return Result.failure("Secure Key Locked",
                    "Your secure key is locked, so access can't be shared right now. Sign out and sign in again.");
        }

        String employee = api.request("LOOKUP_USER," + callerId + "," + employeeId);
        if (!employee.startsWith("USER_NAME,")
                || employee.substring("USER_NAME,".length()).trim().equals("Not Found")) {
            return Result.failure("No Such Employee", "No employee has the ID " + employeeId + ".");
        }

        String entry = api.request("GET_COMP," + callerId + "," + department(departmentId) + "," + website);
        if (!entry.startsWith("FOUND,")) {
            return Result.failure("Not Found",
                    "No shared password is saved for " + website + " yet. Save it first, then share it.");
        }
        String[] parts = entry.split(",", -1);
        String entryFormat = parts.length > 3 ? parts[3].trim() : "";
        String wrappedEntryKey = parts.length > 4 ? parts[4].trim() : "";
        if (entryFormat.isEmpty() || LEGACY_FORMAT.equalsIgnoreCase(entryFormat)) {
            return Result.failure("Can't Share This Entry",
                    "This password was saved by an older version of the app, so its key can't be shared.");
        }
        if (wrappedEntryKey.isEmpty()) {
            return Result.failure("Not Shared With You",
                    "This password's key hasn't been shared with you, so you can't pass it on. "
                            + "Ask the admin who saved it.");
        }

        byte[] dataKey;
        try {
            dataKey = accountKeys.unwrapDataKey(wrappedEntryKey);
        } catch (WrongPasswordException e) {
            return Result.failure("Unlock Failed",
                    "This password's key was not made for your account, so it can't be shared.");
        }

        String recipientKey = api.request("LOOKUP_PUBKEY," + callerId + "," + employeeId);
        if (!recipientKey.startsWith("PUBKEY,")) {
            return Result.failure("Employee Not Ready",
                    employeeId + " needs to sign in to the vault once before access can be shared.");
        }
        String wrappedForEmployee = AccountKeyManager.wrapDataKeyForRecipient(
                recipientKey.substring("PUBKEY,".length()).trim(), dataKey);
        Arrays.fill(dataKey, (byte) 0);

        String reply = api.request("GRANT," + employeeId + "," + website + "," + wrappedForEmployee);
        if (reply.startsWith("SUCCESS")) {
            return Result.success(employeeId + " can now open the password for " + website + ".");
        }
        if (reply.contains("NO_RECIPIENT_KEY")) {
            return Result.failure("Employee Not Ready",
                    employeeId + " needs to sign in to the vault once before access can be shared.");
        }
        if (reply.contains("UNKNOWN_EMPLOYEE")) {
            return Result.failure("No Such Employee", "No employee has the ID " + employeeId + ".");
        }
        if (reply.contains("LEGACY_ENTRY")) {
            return Result.failure("Can't Share This Entry",
                    "This password was saved by an older version of the app, so its key can't be shared.");
        }
        if (reply.contains("NO_ENTRY")) {
            return Result.failure("Not Found", "No shared password is saved for " + website + " yet.");
        }
        return Result.failure("Not Shared", "Could not share access right now. Please try again.");
    }

    private static String describeSaveFailure(String reply, boolean wasUpdate) {
        if (reply.contains("ENTRY_EXISTS")) {
            return "Someone saved this name a moment ago. Please try again.";
        }
        if (reply.contains("LEGACY_ENTRY")) {
            return "A shared password with this name was saved by an older version of the app and can't be changed.";
        }
        if (reply.contains("NO_ACCOUNT_KEY")) {
            return "Your secure key isn't set up on the server. Sign out and sign in again.";
        }
        if (reply.contains("NO_ENTRY_KEY")) {
            return "This password's key isn't available to your account, so it can't be changed.";
        }
        if (reply.contains("NOT_ALLOWED")) {
            return "Only the person who saved this password, or an admin who can open it, can change it.";
        }
        return wasUpdate
                ? "Could not update the shared password. Please try again."
                : "Could not save the shared password. Please try again.";
    }

    private static String department(String departmentId) {
        return departmentId != null ? departmentId : "NONE";
    }
}
