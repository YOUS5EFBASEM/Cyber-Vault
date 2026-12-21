package vault.server;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.client.ApiClient;
import vault.client.CompanyVaultClient;
import vault.client.KeyMaterialBootstrap;
import vault.security.AESCipher;
import vault.security.AccountKeyManager;
import vault.security.CipherMechanism;
import vault.testing.TlsTestSupport;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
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
 * Getting into the shared space.
 *
 * <p>There is no clearance step any more: the old department-token dialog could never let anybody
 * in (no token was ever configured), and access is decided per entry by the administrator's grant.
 * An employee opens the shared screen, sees only what was granted, and gets the existing plain
 * refusal for anything else. These tests drive the same client classes the screens use, so they
 * cover exactly the requests the shared screen makes.
 *
 * <p>Runs headless over TLS against a real {@link ClientHandler} with fake accounts and a throwaway
 * data directory.
 */
class SharedVaultAccessTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";
    private static final String WEBSITE = "portal.example";
    private static final String USERNAME = "portal-user";
    private static final String PASSWORD = "S3cret-portal";

    private static final CipherMechanism CIPHER = new AESCipher();

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    private static String firstAdminId;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-shared-access-test-home");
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
        }, "vault-shared-access-test-acceptor");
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
    void anEmployeeReachesTheSharedEntriesWithNoTokenStep() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId);

        try (Session employee = new Session(employeeId, EMPLOYEE_PASSWORD)) {
            // Exactly the first request the shared screen makes when it opens.
            assertEquals("NOT_FOUND", employee.api.request("GET_COMP," + employeeId + ",NONE," + WEBSITE),
                    "an employee with nothing granted sees an empty shared space, not a clearance prompt");

            // The old clearance step is gone from the server as well, so nothing can ask for a token.
            assertEquals("FAILED,UNSUPPORTED_REQUEST", employee.api.request("VERIFY_TOKEN,anything"),
                    "the token command no longer exists");
        }
    }

    @Test
    void aGrantedEntryOpensForAnEmployeeWithNoToken() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId);

        try (Session admin = new Session(adminId, ADMIN_PASSWORD);
             Session employee = new Session(employeeId, EMPLOYEE_PASSWORD)) {

            CompanyVaultClient.Result saved = CompanyVaultClient.save(
                    admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            assertTrue(saved.isOk(), saved.getMessage());

            CompanyVaultClient.Result shared = CompanyVaultClient.grant(
                    admin.api, adminId, null, admin.keys, employeeId, WEBSITE);
            assertTrue(shared.isOk(), shared.getMessage());

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    employee.api, employeeId, null, employee.keys, CIPHER, WEBSITE);
            assertTrue(opened.isOk(), opened.getMessage());
            assertNotNull(opened.getEntry());
            assertEquals(USERNAME, opened.getEntry().getUsername());
            assertEquals(PASSWORD, opened.getEntry().getPassword());
        }
    }

    @Test
    void anUngrantedEntryIsRefusedWithTheExistingMessage() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId);

        try (Session admin = new Session(adminId, ADMIN_PASSWORD);
             Session employee = new Session(employeeId, EMPLOYEE_PASSWORD)) {

            assertTrue(CompanyVaultClient.save(admin.api, adminId, null, admin.keys, CIPHER,
                    WEBSITE, USERNAME, PASSWORD).isOk());

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    employee.api, employeeId, null, employee.keys, CIPHER, WEBSITE);
            assertFalse(opened.isOk(), "an entry that was not granted must not open");
            assertEquals("Not Found", opened.getTitle());
            assertEquals("No shared password for this website is available to you.", opened.getMessage());
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String createFirstAdmin() throws Exception {
        if (firstAdminId != null) {
            return firstAdminId;
        }
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            firstAdminId = reply.substring("SUCCESS,".length());
            return firstAdminId;
        }
    }

    private static String createEmployee(String adminId) throws Exception {
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            String reply = api.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    /** A signed-in client with its key material, the way the screens hold them. */
    private static final class Session implements AutoCloseable {
        private final ApiClient api;
        private final AccountKeyManager keys;

        private Session(String userId, String password) throws Exception {
            api = new ApiClient("127.0.0.1", port);
            api.login(userId, password);
            keys = KeyMaterialBootstrap.prepare(api, password);
        }

        @Override
        public void close() {
            api.close();
        }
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
