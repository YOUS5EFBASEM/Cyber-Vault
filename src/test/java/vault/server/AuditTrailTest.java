package vault.server;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.client.ApiClient;
import vault.client.KeyMaterialBootstrap;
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
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The audit log covers everything that matters, and nothing that should not be written down.
 *
 * <p>Every action here is one an administrator or an employee can really take. Afterwards the log
 * has to show each of them, and must not contain a password, a key or a piece of ciphertext.
 *
 * <p>Runs headless over TLS against a real {@link ClientHandler} with fake accounts and a throwaway
 * data directory.
 */
class AuditTrailTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";
    private static final String NEW_PASSWORD = "brandnewpass9";
    private static final String WEBSITE = "portal.example";
    private static final String PERSONAL_SITE = "personal.example";

    private static final CipherMechanism CIPHER = new AESCipher();

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path AUDIT_LOG_FILE;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-audit-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
        AUDIT_LOG_FILE = DATA_DIR.resolve("audit_log.txt");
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
        }, "vault-audit-test-acceptor");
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
    void everyImportantActionIsRecordedAndNoSecretIs() throws Exception {
        String adminId;
        String employeeId;
        String waitingId;
        String rejectedId;
        String cipherTextSent;

        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            adminId = reply.substring("SUCCESS,".length());
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));

            // A failed sign-in for the same id.
            try (ApiClient wrong = new ApiClient("127.0.0.1", port)) {
                assertEquals("FAILED", wrong.request("LOGIN," + adminId + ",wrongpassword9"));
            }

            AccountKeyManager adminKeys = KeyMaterialBootstrap.prepare(api, ADMIN_PASSWORD);

            // A personal entry, saved and deleted.
            byte[] personalDataKey = AccountKeyManager.newDataKey();
            String personalEntryKey = AccountKeyManager.encodeKey(personalDataKey);
            String personalUser = CIPHER.encrypt("me", personalEntryKey);
            String personalPass = CIPHER.encrypt("S3cret!", personalEntryKey);
            assertEquals("SUCCESS", api.request("SAVE_PERS," + adminId + "," + PERSONAL_SITE + ","
                    + personalUser + "," + personalPass));
            assertEquals("SUCCESS,Entry deleted.",
                    api.request("DELETE_PERS," + adminId + "," + PERSONAL_SITE));

            // A new employee, who changes their password before any shared entry exists.
            String created = api.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee");
            employeeId = created.substring("SUCCESS,".length());
            try (ApiClient employee = new ApiClient("127.0.0.1", port)) {
                assertEquals("USER", employee.login(employeeId, EMPLOYEE_PASSWORD));
                AccountKeyManager employeeKeys = KeyMaterialBootstrap.prepare(employee, EMPLOYEE_PASSWORD);
                assertEquals("SUCCESS", employee.request("UPDATE_PASS," + employeeId + ","
                        + EMPLOYEE_PASSWORD + "," + NEW_PASSWORD + ","
                        + employeeKeys.rewrapForPassword(NEW_PASSWORD)));
            }

            // A shared entry: saved, granted, revoked, deleted.
            byte[] dataKey = AccountKeyManager.newDataKey();
            String entryKey = AccountKeyManager.encodeKey(dataKey);
            String encUser = CIPHER.encrypt("portal-user", entryKey);
            String encPass = CIPHER.encrypt("S3cret-portal", entryKey);
            cipherTextSent = encUser;
            assertTrue(api.request("SAVE_COMP_V2," + adminId + "," + WEBSITE + ","
                    + encUser + "," + encPass + "," + adminKeys.wrapDataKeyForSelf(dataKey)).startsWith("SUCCESS"),
                    "the shared entry must be saved");

            String employeePublicKey;
            try (ApiClient lookup = new ApiClient("127.0.0.1", port)) {
                lookup.login(adminId, ADMIN_PASSWORD);
                employeePublicKey = lookup.request("LOOKUP_PUBKEY," + adminId + "," + employeeId)
                        .substring("PUBKEY,".length()).trim();
            }
            assertTrue(api.request("GRANT," + employeeId + "," + WEBSITE + ","
                    + AccountKeyManager.wrapDataKeyForRecipient(employeePublicKey, dataKey)).startsWith("SUCCESS"),
                    "the grant must be accepted");
            assertEquals("SUCCESS,Access revoked.", api.request("REVOKE," + employeeId + "," + WEBSITE));
            assertTrue(api.request("DELETE_COMP," + adminId + "," + WEBSITE).startsWith("SUCCESS"),
                    "the shared entry must be deleted");

            // Lock, unlock, a sign-up, an activation and a rejection.
            assertTrue(api.request("LOCK_USER," + adminId + "," + employeeId).startsWith("SUCCESS"));
            assertTrue(api.request("UNLOCK_USER," + adminId + "," + employeeId).startsWith("SUCCESS"));

            try (ApiClient walkIn = new ApiClient("127.0.0.1", port)) {
                waitingId = walkIn.request("REGISTER," + EMPLOYEE_PASSWORD + ",Walk In Person")
                        .substring("SUCCESS,".length());
            }
            assertTrue(api.request("ACTIVATE_USER," + adminId + "," + waitingId).startsWith("SUCCESS"));

            try (ApiClient walkIn = new ApiClient("127.0.0.1", port)) {
                rejectedId = walkIn.request("REGISTER," + EMPLOYEE_PASSWORD + ",Turned Down")
                        .substring("SUCCESS,".length());
            }
            assertTrue(api.request("REJECT_USER," + adminId + "," + rejectedId).startsWith("SUCCESS"));
        }

        String log = Files.readString(AUDIT_LOG_FILE, StandardCharsets.UTF_8);

        assertTrue(log.contains("First account created as the administrator"), "account creation");
        assertTrue(log.contains("SIGN-IN: " + adminId + " signed in as ADMIN"), "successful sign-in");
        assertTrue(log.contains("Failed login attempt for user '" + adminId + "'"), "failed sign-in");
        assertTrue(log.contains("saved a personal entry"), "personal entry saved");
        assertTrue(log.contains("deleted a personal entry"), "personal entry deleted");
        assertTrue(log.contains("saved a shared entry for " + WEBSITE), "shared entry saved");
        assertTrue(log.contains("shared " + WEBSITE + " with " + employeeId), "grant");
        assertTrue(log.contains("revoked"), "revoke");
        assertTrue(log.contains("deleted the shared entry for " + WEBSITE), "shared entry deleted");
        assertTrue(log.contains("created a new employee account"), "admin-created account");
        assertTrue(log.contains("Password changed for " + employeeId), "password change");
        assertTrue(log.contains("locked the account " + employeeId), "lock");
        assertTrue(log.contains("unlocked the account " + employeeId), "unlock");
        assertTrue(log.contains("SIGN-UP: new employee account created"), "sign-up");
        assertTrue(log.contains("activated the account " + waitingId), "activation");
        assertTrue(log.contains("rejected the sign-up " + rejectedId), "rejection");

        // Nothing that must never be written down.
        assertFalse(log.contains(ADMIN_PASSWORD), "a password reached the log");
        assertFalse(log.contains(EMPLOYEE_PASSWORD), "a password reached the log");
        assertFalse(log.contains(NEW_PASSWORD), "a password reached the log");
        assertFalse(log.contains(cipherTextSent), "ciphertext reached the log");
        assertFalse(log.contains("BEGIN PRIVATE KEY"), "key material reached the log");
        assertFalse(log.contains("wrapped"), "key material reached the log");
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
