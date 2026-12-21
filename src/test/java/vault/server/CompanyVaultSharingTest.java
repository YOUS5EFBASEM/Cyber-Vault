package vault.server;

import vault.testing.TlsTestSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.security.AccountKeyManager;
import vault.security.AESCipher;
import vault.security.CipherMechanism;
import vault.security.WrongPasswordException;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end cover for the shared company vault: one data key per entry, wrapped once per person
 * who may read it, with the server only storing ciphertext and permission rows.
 *
 * <p>Runs headless against a real {@link ClientHandler} over loopback with fake accounts, fake
 * entries and a throwaway data directory. No real vault directory is touched.
 */
class CompanyVaultSharingTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String ALICE_PASSWORD = "alicepass123";
    private static final String BOB_PASSWORD = "bobpass1234";
    private static final String NEW_PASSWORD = "brandnewpass9";

    private static final CipherMechanism CIPHER = new AESCipher();

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    /** The first account on a fresh vault is its administrator; remembered for the running test. */
    private static String firstAdminId;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-company-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        // Ask the handler itself where it keeps data, so this test always agrees with the server
        // even when another test class has already loaded it.
        DATA_DIR = ClientHandler.getDataDirectory();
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
                    new ClientHandler(socket).start();
                } catch (IOException e) {
                    return;
                }
            }
        }, "vault-company-test-acceptor");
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
        firstAdminId = null;
        Files.createDirectories(DATA_DIR);
        try (Stream<Path> entries = Files.list(DATA_DIR)) {
            for (Path path : entries.collect(Collectors.toList())) {
                deleteRecursively(path);
            }
        }
    }

    // ---------------------------------------------------------------- the headline flow

    @Test
    void grantedEmployeeReadsTheSharedPasswordAndAnUngrantedOneGetsNothing() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        String bobId = registerUser(BOB_PASSWORD, "Bob Employee");

        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);
        AccountKeyManager bobKeys = signIn(bobId, BOB_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, "portal.example", aliceKeys, dataKey);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            String reply = session.request("GET_COMP," + aliceId + ",NONE,portal.example");
            assertTrue(reply.startsWith("FOUND,"), reply);
            String[] parts = reply.split(",", -1);
            assertEquals("v2", parts[3], "a shared entry carries its format marker");
            assertFalse(parts[4].isEmpty(), "the granted employee receives a wrapped entry key");

            String aliceEntryKey = AccountKeyManager.encodeKey(aliceKeys.unwrapDataKey(parts[4]));
            assertEquals("portal-user", CIPHER.decrypt(parts[1], aliceEntryKey));
            assertEquals("S3cret-portal", CIPHER.decrypt(parts[2], aliceEntryKey));
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + bobId + "," + BOB_PASSWORD));
            assertEquals("NOT_FOUND", session.request("GET_COMP," + bobId + ",NONE,portal.example"),
                    "an employee without the grant must not even receive the ciphertext");
        }

        assertTrue(bobKeys.isUnlocked());
        assertTrue(logLinesContaining("Unauthorized fetch attempt").stream()
                .anyMatch(line -> line.contains(bobId)), "the refused fetch is audited");
    }

    @Test
    void revocationStopsTheNextFetchAndTheAdminKeepsAccess() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, "portal.example", aliceKeys, dataKey);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertTrue(session.request("GET_COMP," + aliceId + ",NONE,portal.example").startsWith("FOUND,"));
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertTrue(session.request("REVOKE," + aliceId + ",portal.example").startsWith("SUCCESS"));
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("NOT_FOUND", session.request("GET_COMP," + aliceId + ",NONE,portal.example"),
                    "the next fetch after a revoke is refused");
        }
        assertFalse(Files.exists(DATA_DIR.resolve("company_keys.txt"))
                        && Files.readString(DATA_DIR.resolve("company_keys.txt"), StandardCharsets.UTF_8).contains(aliceId),
                "the revoked employee keeps no wrapped entry key on the server");

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("GET_COMP," + adminId + ",NONE,portal.example");
            assertTrue(reply.startsWith("FOUND,"), reply);
            String[] parts = reply.split(",", -1);
            String adminEntryKey = AccountKeyManager.encodeKey(adminKeys.unwrapDataKey(parts[4]));
            assertEquals("S3cret-portal", CIPHER.decrypt(parts[2], adminEntryKey),
                    "revoking an employee must not take access away from the admin");
        }
    }

    @Test
    void theAuthorCanUpdateTheEntryAndGranteesStillReadIt() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, "portal.example", aliceKeys, dataKey);
        String aliceKeyRowBefore = keyRowFor("portal.example", aliceId);

        String entryKey = AccountKeyManager.encodeKey(dataKey);
        String newUser = CIPHER.encrypt("portal-user-2", entryKey);
        String newPass = CIPHER.encrypt("Rotated-portal-2", entryKey);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("SUCCESS", session.request("UPDATE_COMP," + adminId + ",portal.example," + newUser + "," + newPass));
        }

        assertEquals(aliceKeyRowBefore, keyRowFor("portal.example", aliceId),
                "an update keeps the entry key, so existing grants stay valid");
        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            String[] parts = session.request("GET_COMP," + aliceId + ",NONE,portal.example").split(",", -1);
            String aliceEntryKey = AccountKeyManager.encodeKey(aliceKeys.unwrapDataKey(parts[4]));
            assertEquals("portal-user-2", CIPHER.decrypt(parts[1], aliceEntryKey));
            assertEquals("Rotated-portal-2", CIPHER.decrypt(parts[2], aliceEntryKey));
        }
    }

    @Test
    void aGrantedEmployeeCannotRewriteTheSharedEntry() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, "portal.example", aliceKeys, dataKey);

        String entryKey = AccountKeyManager.encodeKey(dataKey);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("FAILED,NOT_ALLOWED", session.request("UPDATE_COMP," + aliceId + ",portal.example,"
                    + CIPHER.encrypt("hijacked", entryKey) + "," + CIPHER.encrypt("hijacked", entryKey)),
                    "read access must not become write access");
        }
    }

    // ---------------------------------------------------------------- legacy data

    @Test
    void legacyCompanyRowIsServedAsLegacyAndCannotBeOverwrittenOrShared() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);

        Path companyVault = DATA_DIR.resolve("company_vault.txt");
        String legacyRow = "old.example,legacyEncUser,legacyEncPass";
        Files.writeString(companyVault, legacyRow + "\n", StandardCharsets.UTF_8);

        byte[] dataKey = AccountKeyManager.newDataKey();
        String wrapped = adminKeys.wrapDataKeyForSelf(dataKey);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FOUND,legacyEncUser,legacyEncPass,legacy",
                    session.request("GET_COMP," + adminId + ",NONE,old.example"));
            assertEquals("FAILED,LEGACY_ENTRY", session.request("SAVE_COMP_V2," + adminId + ",old.example,"
                    + CIPHER.encrypt("u", AccountKeyManager.encodeKey(dataKey)) + ","
                    + CIPHER.encrypt("p", AccountKeyManager.encodeKey(dataKey)) + "," + wrapped));
            assertEquals("FAILED,LEGACY_ENTRY", session.request("UPDATE_COMP," + adminId + ",old.example,"
                    + CIPHER.encrypt("u", AccountKeyManager.encodeKey(dataKey)) + ","
                    + CIPHER.encrypt("p", AccountKeyManager.encodeKey(dataKey))));
            assertEquals("FAILED,LEGACY_ENTRY", session.request("GRANT," + aliceId + ",old.example,"
                    + AccountKeyManager.wrapDataKeyForRecipient(aliceKeys.getPublicKeyBase64(), dataKey)));
        }

        assertEquals(legacyRow + "\n",
                Files.readString(companyVault, StandardCharsets.UTF_8),
                "a legacy row is never migrated or rewritten");
    }

    @Test
    void anOldPermissionRowStillParsesButCarriesNoEntryKey() throws Exception {
        String adminId = registerAdmin();
        String bobId = registerUser(BOB_PASSWORD, "Bob Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        signIn(bobId, BOB_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        Files.writeString(DATA_DIR.resolve("permissions.txt"), bobId + ",portal.example,2026-12-01 10:00:00\n",
                StandardCharsets.UTF_8);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + bobId + "," + BOB_PASSWORD));
            String reply = session.request("GET_COMP," + bobId + ",NONE,portal.example");
            assertTrue(reply.startsWith("FOUND,"), "an old permission row still authorizes the fetch");
            String[] parts = reply.split(",", -1);
            assertEquals(5, parts.length, "the reply keeps its shape for a permission row without a key");
            assertTrue(parts[4].isEmpty(), "there is no wrapped key for a row granted by an older build");
        }
    }

    // ---------------------------------------------------------------- grant edge cases

    @Test
    void grantToAnEmployeeWithoutKeyMaterialIsRefused() throws Exception {
        String adminId = registerAdmin();
        String bobId = registerUser(BOB_PASSWORD, "Bob Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);

        String wrappedForBob = AccountKeyManager.wrapDataKeyForRecipient(
                AccountKeyManager.createNew(BOB_PASSWORD).getPublicKeyBase64(), dataKey);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FAILED,NO_RECIPIENT_KEY",
                    session.request("GRANT," + bobId + ",portal.example," + wrappedForBob),
                    "an employee who never signed in has no public key to wrap for");
        }
    }

    @Test
    void grantToAnUnknownEmployeeOrAMissingEntryIsRefused() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        String wrappedForAlice = AccountKeyManager.wrapDataKeyForRecipient(aliceKeys.getPublicKeyBase64(), dataKey);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FAILED,UNKNOWN_EMPLOYEE", session.request("GRANT,EMP-0000,portal.example," + wrappedForAlice));
            assertEquals("FAILED,NO_ENTRY", session.request("GRANT," + aliceId + ",missing.example," + wrappedForAlice));
        }
    }

    @Test
    void aGrantWithoutAKeyIsRefused() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        signIn(aliceId, ALICE_PASSWORD);
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal",
                AccountKeyManager.newDataKey());

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FAILED,KEY_REQUIRED", session.request("GRANT," + aliceId + ",portal.example"),
                    "a permission row alone would not let the employee open anything");
        }
    }

    // ---------------------------------------------------------------- authorization

    @Test
    void employeesCannotUseAdminCommands() throws Exception {
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("DENIED,Unauthorized", session.request("SAVE_COMP_V2," + aliceId + ",portal.example,"
                    + CIPHER.encrypt("u", AccountKeyManager.encodeKey(dataKey)) + ","
                    + CIPHER.encrypt("p", AccountKeyManager.encodeKey(dataKey)) + ","
                    + aliceKeys.wrapDataKeyForSelf(dataKey)));
            assertEquals("DENIED,Unauthorized", session.request("LOOKUP_PUBKEY," + aliceId + "," + aliceId));
            assertEquals("DENIED,Unauthorized", session.request("GRANT," + aliceId + ",portal.example,"
                    + aliceKeys.wrapDataKeyForSelf(dataKey)));
        }
    }

    @Test
    void keyMaterialCommandsRequireASignedInSession() throws Exception {
        try (Session session = new Session()) {
            assertEquals("DENIED,UNAUTHENTICATED", session.request("GET_MY_KEY"));
            assertEquals("DENIED,UNAUTHENTICATED",
                    session.request("SET_MY_KEY,EMP-1000,c2FsdA==,cHVi,cHJpdg=="));
        }
    }

    @Test
    void anAccountCannotReplaceItsRegisteredKeyMaterial() throws Exception {
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        signIn(aliceId, ALICE_PASSWORD);
        AccountKeyManager replacement = AccountKeyManager.createNew(ALICE_PASSWORD);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("FAILED,KEY_EXISTS", session.request("SET_MY_KEY," + aliceId + ","
                    + replacement.getKeySaltBase64() + "," + replacement.getPublicKeyBase64() + ","
                    + replacement.getWrappedPrivateKeyBase64()),
                    "swapping the public key would silently orphan every existing grant");
            assertEquals("FAILED,INVALID_KEY_MATERIAL",
                    session.request("SET_MY_KEY," + aliceId + ",not base64,also not,still not"));
        }
    }

    // ---------------------------------------------------------------- key handling

    @Test
    void aKeyWrappedForSomebodyElseDoesNotOpen() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        String bobId = registerUser(BOB_PASSWORD, "Bob Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);
        AccountKeyManager bobKeys = signIn(bobId, BOB_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        String wrappedForBob = AccountKeyManager.wrapDataKeyForRecipient(bobKeys.getPublicKeyBase64(), dataKey);

        assertThrows(WrongPasswordException.class, () -> aliceKeys.unwrapDataKey(wrappedForBob),
                "the server cannot check this, so the key itself must refuse the wrong account");
    }

    @Test
    void nothingReadableIsStoredOnTheServer() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);

        byte[] dataKey = AccountKeyManager.newDataKey();
        saveSharedEntry(adminId, adminKeys, "portal.example", "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, "portal.example", aliceKeys, dataKey);

        String dataKeyBase64 = AccountKeyManager.encodeKey(dataKey);
        List<String> stored = new ArrayList<>();
        for (String name : List.of("company_vault.txt", "company_keys.txt", "user_keys.txt", "audit_log.txt")) {
            Path file = DATA_DIR.resolve(name);
            if (Files.exists(file)) {
                stored.add(Files.readString(file, StandardCharsets.UTF_8));
            }
        }
        assertFalse(stored.isEmpty(), "the shared entry must have been written somewhere");
        for (String content : stored) {
            assertFalse(content.contains("S3cret-portal"), "no plaintext password on the server");
            assertFalse(content.contains("portal-user"), "no plaintext username on the server");
            assertFalse(content.contains(dataKeyBase64), "no unwrapped entry key on the server");
            assertFalse(content.contains(ADMIN_PASSWORD), "no login password on the server");
            // The wrapped private key is stored on purpose: it is ciphertext that only the login
            // password can open, and this test proves the readable values never reach the server.
            assertFalse(content.contains("portal.example,portal-user"),
                    "no readable entry row on the server");
        }
    }

    @Test
    void passwordChangeKeepsTheAccountKeyPairWhenItIsRewrapped() throws Exception {
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();
        String wrappedForAlice = aliceKeys.wrapDataKeyForSelf(dataKey);
        String publicKeyBefore = aliceKeys.getPublicKeyBase64();

        String rewrapped = aliceKeys.rewrapForPassword(NEW_PASSWORD);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("SUCCESS", session.request("UPDATE_PASS," + aliceId + "," + ALICE_PASSWORD + ","
                    + NEW_PASSWORD + "," + rewrapped));
        }

        AccountKeyManager afterChange = signIn(aliceId, NEW_PASSWORD);
        assertEquals(publicKeyBefore, afterChange.getPublicKeyBase64(), "the key pair survives a password change");
        assertEquals(rewrapped, afterChange.getWrappedPrivateKeyBase64());
        String entryKeyAfterChange = AccountKeyManager.encodeKey(afterChange.unwrapDataKey(wrappedForAlice));
        assertEquals("S3cret-portal", CIPHER.decrypt(CIPHER.encrypt("S3cret-portal", entryKeyAfterChange),
                entryKeyAfterChange), "entries wrapped before the change still open");
    }

    @Test
    void passwordChangeWithoutARewrappedKeyDropsUnusableKeyMaterial() throws Exception {
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        signIn(aliceId, ALICE_PASSWORD);
        Path keyStore = DATA_DIR.resolve("user_keys.txt");
        assertTrue(Files.exists(keyStore) && Files.readString(keyStore, StandardCharsets.UTF_8).contains(aliceId));

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("SUCCESS", session.request("UPDATE_PASS," + aliceId + "," + ALICE_PASSWORD + "," + NEW_PASSWORD));
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + NEW_PASSWORD));
            assertEquals("NO_KEY", session.request("GET_MY_KEY"),
                    "key material that can never be opened again is removed instead of left behind");
        }
    }

    // ---------------------------------------------------------------- helpers

    private static final class Session implements AutoCloseable {
        private final Socket socket;
        private final BufferedReader in;
        private final PrintWriter out;

        private Session() throws IOException {
            socket = TlsTestSupport.loopbackClient(port);
            socket.setSoTimeout(20000);
            in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            out = new PrintWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);
        }

        private String request(String line) throws IOException {
            out.println(line);
            return in.readLine();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    /** Account creation is admin-only, so every test starts by creating the vault's first admin. */
    private static String registerAdmin() throws IOException {
        if (firstAdminId != null) {
            return firstAdminId;
        }
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "first account creation failed: " + reply);
            firstAdminId = reply.substring("SUCCESS,".length());
        }
        return firstAdminId;
    }

    private static String registerUser(String password, String fullName) throws IOException {
        String adminId = registerAdmin();
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("REGISTER," + password + "," + fullName);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "employee creation failed: " + reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    /** Signs in and makes sure the account has key material, the way the client does at login. */
    private static AccountKeyManager signIn(String userId, String password) throws IOException {
        try (Session session = new Session()) {
            String login = session.request("LOGIN," + userId + "," + password);
            assertTrue(login.startsWith("SUCCESS,"), login);
            String keyReply = session.request("GET_MY_KEY");
            if ("NO_KEY".equals(keyReply)) {
                AccountKeyManager fresh = AccountKeyManager.createNew(password);
                assertEquals("SUCCESS", session.request("SET_MY_KEY," + userId + ","
                        + fresh.getKeySaltBase64() + "," + fresh.getPublicKeyBase64() + ","
                        + fresh.getWrappedPrivateKeyBase64()));
                return fresh;
            }
            assertTrue(keyReply.startsWith("MY_KEY,"), keyReply);
            String[] parts = keyReply.split(",", -1);
            return AccountKeyManager.unlock(password, parts[1], parts[2], parts[3]);
        }
    }

    private static void saveSharedEntry(String adminId, AccountKeyManager adminKeys, String website,
                                        String username, String password, byte[] dataKey) throws IOException {
        String entryKey = AccountKeyManager.encodeKey(dataKey);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("SUCCESS", session.request("SAVE_COMP_V2," + adminId + "," + website + ","
                    + CIPHER.encrypt(username, entryKey) + "," + CIPHER.encrypt(password, entryKey) + ","
                    + adminKeys.wrapDataKeyForSelf(dataKey)));
        }
    }

    private static void grant(String adminId, String employeeId, String website,
                              AccountKeyManager employeeKeys, byte[] dataKey) throws IOException {
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("SUCCESS,Access granted.", session.request("GRANT," + employeeId + "," + website + ","
                    + AccountKeyManager.wrapDataKeyForRecipient(employeeKeys.getPublicKeyBase64(), dataKey)));
        }
    }

    private static String keyRowFor(String website, String userId) throws IOException {
        Path file = DATA_DIR.resolve("company_keys.txt");
        if (!Files.exists(file)) {
            return "";
        }
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.toLowerCase().startsWith((website + "," + userId).toLowerCase() + ",")) {
                return line;
            }
        }
        return "";
    }

    private static List<String> logLinesContaining(String needle) throws IOException {
        Path log = DATA_DIR.resolve("audit_log.txt");
        if (!Files.exists(log)) {
            return List.of();
        }
        try (Stream<String> lines = Files.lines(log, StandardCharsets.UTF_8)) {
            return lines.filter(line -> line.contains(needle)).collect(Collectors.toList());
        }
    }

    private static void deleteRecursively(Path path) throws IOException {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(path)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).collect(Collectors.toList())) {
                Files.deleteIfExists(p);
            }
        }
    }
}
