package vault.client;

import vault.testing.TlsTestSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.security.AccountKeyManager;
import vault.security.AESCipher;
import vault.security.CipherMechanism;
import vault.server.ClientHandler;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Drives the shared company vault through the same client classes the screens use
 * ({@link ApiClient}, {@link KeyMaterialBootstrap}, {@link CompanyVaultClient}) against a real
 * server over loopback, with fake accounts and a throwaway data directory.
 */
class CompanyVaultClientTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String ALICE_PASSWORD = "alicepass123";
    private static final String BOB_PASSWORD = "bobpass1234";
    private static final String WEBSITE = "portal.example";
    private static final String USERNAME = "portal-user";
    private static final String PASSWORD = "S3cret-portal";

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
            TEMP_HOME = Files.createTempDirectory("vault-client-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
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
        }, "vault-client-test-acceptor");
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

    @Test
    void theAdminSharesAnEntryAndTheEmployeeOpensIt() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD);
             Client alice = new Client(aliceId, ALICE_PASSWORD)) {

            CompanyVaultClient.Result saved = CompanyVaultClient.save(
                    admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            assertTrue(saved.isOk(), saved.getMessage());
            assertEquals("Shared password saved.", saved.getMessage());

            CompanyVaultClient.Result shared = CompanyVaultClient.grant(
                    admin.api, adminId, null, admin.keys, aliceId, WEBSITE);
            assertTrue(shared.isOk(), shared.getMessage());

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE);
            assertTrue(opened.isOk(), opened.getMessage());
            assertNotNull(opened.getEntry());
            assertEquals(USERNAME, opened.getEntry().getUsername());
            assertEquals(PASSWORD, opened.getEntry().getPassword());
        }
    }

    @Test
    void anEmployeeWithoutTheGrantIsToldNothingIsAvailable() throws Exception {
        String adminId = registerAdmin();
        String bobId = registerUser(BOB_PASSWORD, "Bob Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD);
             Client bob = new Client(bobId, BOB_PASSWORD)) {
            CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    bob.api, bobId, null, bob.keys, CIPHER, WEBSITE);
            assertFalse(opened.isOk());
            assertEquals("Not Found", opened.getTitle());
            assertEquals("No shared password for this website is available to you.", opened.getMessage());
        }
    }

    @Test
    void aRevokedEmployeeLosesTheEntryOnTheNextOpen() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD);
             Client alice = new Client(aliceId, ALICE_PASSWORD)) {
            CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            CompanyVaultClient.grant(admin.api, adminId, null, admin.keys, aliceId, WEBSITE);
            assertTrue(CompanyVaultClient.open(alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE).isOk());

            assertEquals("SUCCESS,Access revoked.", admin.api.request("REVOKE," + aliceId + "," + WEBSITE));

            CompanyVaultClient.Result afterRevoke = CompanyVaultClient.open(
                    alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE);
            assertFalse(afterRevoke.isOk(), "a revoked employee must not open the entry again");
            assertTrue(CompanyVaultClient.open(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE).isOk(),
                    "the admin keeps access after a revoke");
        }
    }

    @Test
    void anUpdateFromTheAdminKeepsTheEmployeeReading() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD);
             Client alice = new Client(aliceId, ALICE_PASSWORD)) {
            CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            CompanyVaultClient.grant(admin.api, adminId, null, admin.keys, aliceId, WEBSITE);

            CompanyVaultClient.Result updated = CompanyVaultClient.save(
                    admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, "portal-user-2", "Rotated-portal-2");
            assertTrue(updated.isOk(), updated.getMessage());
            assertEquals("Shared password updated.", updated.getMessage());

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE);
            assertTrue(opened.isOk(), opened.getMessage());
            assertEquals("portal-user-2", opened.getEntry().getUsername());
            assertEquals("Rotated-portal-2", opened.getEntry().getPassword());
            assertEquals(1, storedCompanyRows(), "saving again must update the entry, not add a second one");
        }
    }

    @Test
    void anEmployeeCannotRewriteTheSharedEntry() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD);
             Client alice = new Client(aliceId, ALICE_PASSWORD)) {
            CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            CompanyVaultClient.grant(admin.api, adminId, null, admin.keys, aliceId, WEBSITE);

            CompanyVaultClient.Result overwrite = CompanyVaultClient.save(
                    alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE, "hijacked", "hijacked");
            assertFalse(overwrite.isOk());
            assertEquals("Only the person who saved this password, or an admin who can open it, can change it.",
                    overwrite.getMessage());
        }
    }

    @Test
    void aLegacyEntryIsReportedPlainlyInsteadOfFailingSilently() throws Exception {
        String adminId = registerAdmin();
        Files.writeString(DATA_DIR.resolve("company_vault.txt"),
                "old.example,legacyEncUser,legacyEncPass\n", StandardCharsets.UTF_8);

        try (Client admin = new Client(adminId, ADMIN_PASSWORD)) {
            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    admin.api, adminId, null, admin.keys, CIPHER, "old.example");
            assertFalse(opened.isOk());
            assertEquals("Can't Open This Entry", opened.getTitle());
        }
    }

    @Test
    void aLockedKeyBlocksSharedWorkWithoutTouchingTheServer() throws Exception {
        String adminId = registerAdmin();

        try (Client admin = new Client(adminId, ADMIN_PASSWORD)) {
            admin.keys.lock();

            CompanyVaultClient.Result saved = CompanyVaultClient.save(
                    admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            assertFalse(saved.isOk());
            assertEquals("Secure Key Locked", saved.getTitle());

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    admin.api, adminId, null, admin.keys, CIPHER, WEBSITE);
            assertFalse(opened.isOk());
            assertEquals("Secure Key Locked", opened.getTitle());
            assertEquals(0, storedCompanyRows(), "nothing may be written while the key is locked");
        }
    }

    @Test
    void grantingToAnEmployeeWhoNeverSignedInIsExplained() throws Exception {
        String adminId = registerAdmin();
        String bobId = registerUser(BOB_PASSWORD, "Bob Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD)) {
            CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);

            CompanyVaultClient.Result shared = CompanyVaultClient.grant(
                    admin.api, adminId, null, admin.keys, bobId, WEBSITE);
            assertFalse(shared.isOk());
            assertEquals("Employee Not Ready", shared.getTitle());
        }
    }

    @Test
    void grantingToAnUnknownEmployeeOrAMissingEntryIsExplained() throws Exception {
        String adminId = registerAdmin();
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");

        try (Client admin = new Client(adminId, ADMIN_PASSWORD);
             Client alice = new Client(aliceId, ALICE_PASSWORD)) {
            CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);

            CompanyVaultClient.Result unknown = CompanyVaultClient.grant(
                    admin.api, adminId, null, admin.keys, "EMP-0000", WEBSITE);
            assertEquals("No Such Employee", unknown.getTitle());

            CompanyVaultClient.Result missing = CompanyVaultClient.grant(
                    admin.api, adminId, null, admin.keys, aliceId, "missing.example");
            assertEquals("Not Found", missing.getTitle());
        }
    }

    @Test
    void keyMaterialSurvivesALoginAfterThePasswordChangeFlow() throws Exception {
        String aliceId = registerUser(ALICE_PASSWORD, "Alice Employee");
        String publicKeyBefore;
        String wrappedBefore;

        try (Client alice = new Client(aliceId, ALICE_PASSWORD)) {
            publicKeyBefore = alice.keys.getPublicKeyBase64();
            wrappedBefore = alice.keys.getWrappedPrivateKeyBase64();
        }

        try (Client alice = new Client(aliceId, ALICE_PASSWORD)) {
            assertEquals(publicKeyBefore, alice.keys.getPublicKeyBase64(),
                    "signing in again reuses the registered key pair");
            assertEquals(wrappedBefore, alice.keys.getWrappedPrivateKeyBase64());
            assertTrue(alice.keys.isUnlocked());
        }
    }

    // ---------------------------------------------------------------- helpers

    private static final class Client implements AutoCloseable {
        private final ApiClient api;
        private final AccountKeyManager keys;

        private Client(String userId, String password) throws Exception {
            api = new ApiClient("127.0.0.1", port);
            api.login(userId, password);
            keys = KeyMaterialBootstrap.prepare(api, password);
        }

        @Override
        public void close() {
            api.close();
        }
    }

    /** Account creation is admin-only, so every test starts by creating the vault's first admin. */
    private static String registerAdmin() throws Exception {
        if (firstAdminId != null) {
            return firstAdminId;
        }
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "first account creation failed: " + reply);
            firstAdminId = reply.substring("SUCCESS,".length());
        }
        return firstAdminId;
    }

    private static String registerUser(String password, String fullName) throws Exception {
        String adminId = registerAdmin();
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            String reply = api.request("REGISTER," + password + "," + fullName);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "employee creation failed: " + reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    private static int storedCompanyRows() throws IOException {
        Path file = DATA_DIR.resolve("company_vault.txt");
        if (!Files.exists(file)) {
            return 0;
        }
        int rows = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (!line.isBlank()) {
                rows++;
            }
        }
        return rows;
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
