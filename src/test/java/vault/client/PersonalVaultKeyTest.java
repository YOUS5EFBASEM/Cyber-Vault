package vault.client;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.security.AESCipher;
import vault.security.AccountKeyManager;
import vault.security.CipherMechanism;
import vault.testing.TlsTestSupport;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The personal vault key: one random key per account, stored with the account, protected by the
 * password.
 *
 * <p>This is what makes a password change cheap (re-wrap two blobs, write one row, touch no entry)
 * and what lets personal entries follow the account to another computer. The tests also cover the
 * one-time move for entries written under the old password-plus-local-salt key.
 *
 * <p>Runs headless over TLS against a real {@link ClientHandler} with fake accounts and a throwaway
 * data directory.
 */
class PersonalVaultKeyTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String NEW_PASSWORD = "brandnewpass9";
    private static final String WEBSITE = "portal.example";
    private static final String PERSONAL_SITE = "personal.example";
    private static final String PERSONAL_USER = "me";
    private static final String PERSONAL_PASS = "S3cret!";

    private static final CipherMechanism CIPHER = new AESCipher();

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path USER_KEYS_FILE;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-personal-key-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = vault.server.ClientHandler.getDataDirectory();
        USER_KEYS_FILE = DATA_DIR.resolve("user_keys.txt");
    }

    @BeforeAll
    static void startServer() throws IOException {
        Files.createDirectories(DATA_DIR);
        serverSocket = TlsTestSupport.loopbackServer();
        port = serverSocket.getLocalPort();
        acceptor = new Thread(() -> {
            while (!serverSocket.isClosed()) {
                try {
                    Socket socket = serverSocket.accept();
                    new vault.server.ClientHandler(socket).start();
                } catch (IOException e) {
                    return;
                }
            }
        }, "vault-personal-key-test-acceptor");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    @AfterAll
    static void stopServer() throws IOException {
        if (serverSocket != null) {
            serverSocket.close();
        }
        deleteRecursively(TEMP_HOME);
    }

    @BeforeEach
    void resetDataDirectory() throws IOException {
        Files.createDirectories(DATA_DIR);
        try (Stream<Path> entries = Files.list(DATA_DIR)) {
            for (Path path : entries.collect(Collectors.toList())) {
                deleteRecursively(path);
            }
        }
    }

    @Test
    void aPasswordChangeKeepsBothVaultsAndRetiresTheOldPassword() throws Exception {
        String adminId;
        String personalEntryKey;
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            adminId = reply.substring("SUCCESS,".length());
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            AccountKeyManager keys = KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);
            assertTrue(keys.hasPersonalVaultKey(), "a new account gets its own personal vault key");
            personalEntryKey = keys.getPersonalVaultKeyBase64();

            // A personal entry under the vault key.
            String encUser = CIPHER.encrypt(PERSONAL_USER, personalEntryKey);
            String encPass = CIPHER.encrypt(PERSONAL_PASS, personalEntryKey);
            assertTrue(api.request("SAVE_PERS," + adminId + "," + PERSONAL_SITE + "," + encUser + "," + encPass)
                    .startsWith("SUCCESS"));

            // A shared entry, which used to make a password change impossible.
            byte[] dataKey = AccountKeyManager.newDataKey();
            String entryKey = AccountKeyManager.encodeKey(dataKey);
            assertTrue(api.request("SAVE_COMP_V2," + adminId + "," + WEBSITE + ","
                    + CIPHER.encrypt("portal-user", entryKey) + "," + CIPHER.encrypt("portal-pass", entryKey)
                    + "," + keys.wrapDataKeyForSelf(dataKey)).startsWith("SUCCESS"));

            String rewrapped = keys.rewrapForPassword(NEW_PASSWORD);
            String rewrappedVault = keys.rewrapPersonalVaultKeyForPassword(NEW_PASSWORD);
            assertEquals("SUCCESS", api.request("UPDATE_PASS," + adminId + "," + ADMIN_PASSWORD + ","
                    + NEW_PASSWORD + "," + rewrapped + "," + rewrappedVault),
                    "a password change must work while shared entries exist");
        }

        // The old password is gone.
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            ApiClient.ApiException refused = assertThrows(ApiClient.ApiException.class,
                    () -> api.login(adminId, ADMIN_PASSWORD));
            assertTrue(refused.getMessage().contains("Invalid ID or password"), refused.getMessage());
        }

        // Both vaults still open with the new password, and the vault key itself never changed.
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, NEW_PASSWORD));
            AccountKeyManager keys = KeyMaterialBootstrap.prepare(api, NEW_PASSWORD);
            assertTrue(keys.isUnlocked());
            assertEquals(personalEntryKey, keys.getPersonalVaultKeyBase64(),
                    "the personal vault key is the same key; only its wrapping changed");

            String stored = api.request("GET_PERS," + adminId + "," + PERSONAL_SITE);
            assertTrue(stored.startsWith("FOUND,"), stored);
            String[] fields = stored.substring("FOUND,".length()).split(",", -1);
            assertEquals(PERSONAL_USER, CIPHER.decrypt(fields[0], keys.getPersonalVaultKeyBase64()));
            assertEquals(PERSONAL_PASS, CIPHER.decrypt(fields[1], keys.getPersonalVaultKeyBase64()));

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    api, adminId, null, keys, CIPHER, WEBSITE);
            assertTrue(opened.isOk(), opened.getMessage());
            assertEquals("portal-user", opened.getEntry().getUsername());
        }
    }

    @Test
    void anEntryWrittenUnderTheOldKeyMovesOverAndThenNeedsOnlyTheAccount() throws Exception {
        String adminId;
        String legacyKey;
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            adminId = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin")
                    .substring("SUCCESS,".length());
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));

            // Register the key material first, then make it look like an account from before the
            // change: its row has no personal vault key, and its entry is encrypted with the old
            // password-plus-local-salt key.
            KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);
            dropPersonalVaultKeyColumn(adminId);
            // The old key was made from the password and a local salt file; for the move it is just
            // another AES key, so the test uses a stand-in of the same shape.
            legacyKey = AccountKeyManager.encodeKey(AccountKeyManager.newDataKey());
            assertTrue(api.request("SAVE_PERS," + adminId + "," + PERSONAL_SITE + ","
                    + CIPHER.encrypt(PERSONAL_USER, legacyKey) + ","
                    + CIPHER.encrypt(PERSONAL_PASS, legacyKey)).startsWith("SUCCESS"));

            AccountKeyManager keys = KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);
            assertFalse(keys.hasPersonalVaultKey(), "an old account starts without a vault key");

            PersonalVaultMigration.Outcome outcome = PersonalVaultMigration.ensureVaultKey(
                    api, adminId, ADMIN_PASSWORD, keys, CIPHER, legacyKey);
            assertNull(outcome.getProblem(), "the move should finish cleanly");
            assertEquals(1, outcome.getMoved(), "the one old entry is moved");
            assertTrue(keys.hasPersonalVaultKey(), "the account now owns a vault key");
        }

        // A second computer: only the account and the password, no local salt file involved.
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            AccountKeyManager elsewhere = KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);
            String vaultKey = elsewhere.getPersonalVaultKeyBase64();
            assertNotNull(vaultKey);

            String stored = api.request("GET_PERS," + adminId + "," + PERSONAL_SITE);
            assertTrue(stored.startsWith("FOUND,"), stored);
            String[] fields = stored.substring("FOUND,".length()).split(",", -1);
            assertEquals(PERSONAL_USER, CIPHER.decrypt(fields[0], vaultKey),
                    "the moved entry opens with the account's own key, so it travels with the account");
            assertEquals(PERSONAL_PASS, CIPHER.decrypt(fields[1], vaultKey));
        }
    }

    @Test
    void aMoveThatCannotFinishStopsAndPicksUpNextTime() throws Exception {
        String adminId;
        String legacyKey;
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            adminId = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin")
                    .substring("SUCCESS,".length());
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);
            dropPersonalVaultKeyColumn(adminId);
            // The old key was made from the password and a local salt file; for the move it is just
            // another AES key, so the test uses a stand-in of the same shape.
            legacyKey = AccountKeyManager.encodeKey(AccountKeyManager.newDataKey());

            // One entry that can be moved, and one that neither key can open.
            assertTrue(api.request("SAVE_PERS," + adminId + ",good.example,"
                    + CIPHER.encrypt("me", legacyKey) + "," + CIPHER.encrypt("secret", legacyKey))
                    .startsWith("SUCCESS"));
            assertTrue(api.request("SAVE_PERS," + adminId + ",broken.example,not-a-cipher,not-a-cipher")
                    .startsWith("SUCCESS"));

            AccountKeyManager keys = KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);
            PersonalVaultMigration.Outcome first = PersonalVaultMigration.ensureVaultKey(
                    api, adminId, ADMIN_PASSWORD, keys, CIPHER, legacyKey);
            assertNotNull(first.getProblem(), "an unfinished move has to be reported");
            assertEquals(1, first.getMoved(), "the readable entry is moved");
            assertEquals(1, first.getLeft(), "the unreadable entry is left alone");

            // The unreadable entry is still exactly as it was: nothing half-written.
            assertEquals("FOUND,not-a-cipher,not-a-cipher",
                    api.request("GET_PERS," + adminId + ",broken.example"));

            // Repair it, sign in again, and the move finishes where it stopped.
            assertTrue(api.request("SAVE_PERS," + adminId + ",broken.example,"
                    + CIPHER.encrypt("me2", legacyKey) + "," + CIPHER.encrypt("secret2", legacyKey))
                    .startsWith("SUCCESS"));
            PersonalVaultMigration.Outcome second = PersonalVaultMigration.ensureVaultKey(
                    api, adminId, ADMIN_PASSWORD, keys, CIPHER, legacyKey);
            assertNull(second.getProblem(), second.getProblem());
            assertEquals(1, second.getMoved(), "only the entry left behind is moved this time");
            assertEquals(0, second.getLeft());
        }
    }

    // ---------------------------------------------------------------- helpers

    /** Makes an account look like one created before personal vault keys existed. */
    private static void dropPersonalVaultKeyColumn(String userId) throws IOException {
        List<String> lines = new ArrayList<>();
        for (String line : Files.readAllLines(USER_KEYS_FILE, StandardCharsets.UTF_8)) {
            if (line.isBlank()) {
                continue;
            }
            String[] parts = line.split(",", -1);
            if (parts.length >= 4 && parts[0].equalsIgnoreCase(userId)) {
                lines.add(parts[0] + "," + parts[1] + "," + parts[2] + "," + parts[3]);
            } else {
                lines.add(line);
            }
        }
        Files.write(USER_KEYS_FILE, lines, StandardCharsets.UTF_8);
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(path)) {
            for (Path entry : walk.sorted(Comparator.reverseOrder()).collect(Collectors.toList())) {
                Files.deleteIfExists(entry);
            }
        }
    }
}
