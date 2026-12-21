package vault.server;

import vault.testing.TlsTestSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.security.AccountKeyManager;
import vault.security.AESCipher;
import vault.security.CipherMechanism;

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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Deleting a stored password: your own personal entries, and shared entries you saved or administer.
 * Deleting a shared entry also takes its wrapped keys and access rows with it, so nothing is left
 * behind pointing at an entry that no longer exists.
 *
 * <p>Runs headless against a real {@link ClientHandler} over loopback with fake accounts and a
 * throwaway data directory.
 */
class DeleteEntryTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String ALICE_PASSWORD = "alicepass123";
    private static final String BOB_PASSWORD = "bobpass1234";
    private static final String WEBSITE = "portal.example";

    private static final CipherMechanism CIPHER = new AESCipher();

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path PERSONAL_VAULT;
    private static final Path COMPANY_VAULT;
    private static final Path PERMISSIONS_FILE;
    private static final Path COMPANY_KEYS_FILE;
    private static final Path AUDIT_LOG_FILE;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-delete-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
        PERSONAL_VAULT = DATA_DIR.resolve("personal_vault.txt");
        COMPANY_VAULT = DATA_DIR.resolve("company_vault.txt");
        PERMISSIONS_FILE = DATA_DIR.resolve("permissions.txt");
        COMPANY_KEYS_FILE = DATA_DIR.resolve("company_keys.txt");
        AUDIT_LOG_FILE = DATA_DIR.resolve("audit_log.txt");
    }

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    private static String firstAdminId;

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
        }, "vault-delete-test-acceptor");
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

    // ---------------------------------------------------------------- personal entries

    @Test
    void anEmployeeDeletesTheirOwnPersonalEntry() throws Exception {
        String aliceId = createEmployee("Alice Employee", ALICE_PASSWORD);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("SUCCESS", session.request("SAVE_PERS," + aliceId + ",mail.example,encUser,encPass"));
            assertEquals("FOUND,encUser,encPass", session.request("GET_PERS," + aliceId + ",mail.example"));
            assertEquals("SUCCESS,Entry deleted.", session.request("DELETE_PERS," + aliceId + ",mail.example"));
            assertEquals("NOT_FOUND", session.request("GET_PERS," + aliceId + ",mail.example"));
        }
        assertTrue(logLinesContaining("deleted a personal entry").size() == 1);
    }

    @Test
    void aPersonalDeleteNeverReachesAnotherEmployeesEntry() throws Exception {
        String aliceId = createEmployee("Alice Employee", ALICE_PASSWORD);
        String bobId = createEmployee("Bob Employee", BOB_PASSWORD);

        try (Session alice = new Session(); Session bob = new Session()) {
            assertEquals("SUCCESS,USER", alice.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("SUCCESS", alice.request("SAVE_PERS," + aliceId + ",mail.example,aliceUser,alicePass"));

            assertEquals("SUCCESS,USER", bob.request("LOGIN," + bobId + "," + BOB_PASSWORD));
            assertEquals("NOT_FOUND,No saved password for that website.",
                    bob.request("DELETE_PERS," + bobId + ",mail.example"),
                    "Bob has no entry there, and Alice's row is not his to delete");

            assertEquals("FOUND,aliceUser,alicePass", alice.request("GET_PERS," + aliceId + ",mail.example"));
        }
    }

    @Test
    void aPersonalDeleteIsAuditedWithoutThePassword() throws Exception {
        String aliceId = createEmployee("Alice Employee", ALICE_PASSWORD);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("SUCCESS", session.request("SAVE_PERS," + aliceId + ",mail.example,encUser,encPass"));
            assertEquals("SUCCESS,Entry deleted.", session.request("DELETE_PERS," + aliceId + ",mail.example"));
        }
        List<String> lines = logLinesContaining("deleted a personal entry");
        assertEquals(1, lines.size());
        assertFalse(lines.get(0).contains("encPass"), "no ciphertext in the audit line");
        assertFalse(lines.get(0).contains("mail.example"), "personal site names stay out of the audit line");
    }

    // ---------------------------------------------------------------- shared entries

    @Test
    void theAuthorDeletesASharedEntryAndEverythingHangingOffItGoes() throws Exception {
        String adminId = createFirstAdmin();
        String aliceId = createEmployee("Alice Employee", ALICE_PASSWORD);
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();

        saveSharedEntry(adminId, adminKeys, WEBSITE, "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, WEBSITE, aliceKeys, dataKey);
        assertEquals(2, rowsForWebsite(COMPANY_KEYS_FILE, WEBSITE),
                "one wrapped key for the author and one for the employee who was given access");

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("SUCCESS,Shared password deleted.",
                    session.request("DELETE_COMP," + adminId + "," + WEBSITE));
        }

        assertEquals(0, rowsForWebsite(COMPANY_VAULT, WEBSITE), "the shared entry is gone");
        assertEquals(0, rowsForWebsite(COMPANY_KEYS_FILE, WEBSITE), "no wrapped keys are left behind");
        assertEquals(0, permissionRowsFor(WEBSITE), "no access rows are left behind");
        assertTrue(logLinesContaining("deleted the shared entry").size() == 1);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("NOT_FOUND", session.request("GET_COMP," + aliceId + ",NONE," + WEBSITE));
        }
    }

    @Test
    void anEmployeeCannotDeleteASharedEntryTheyWereOnlyGiven() throws Exception {
        String adminId = createFirstAdmin();
        String aliceId = createEmployee("Alice Employee", ALICE_PASSWORD);
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        AccountKeyManager aliceKeys = signIn(aliceId, ALICE_PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();

        saveSharedEntry(adminId, adminKeys, WEBSITE, "portal-user", "S3cret-portal", dataKey);
        grant(adminId, aliceId, WEBSITE, aliceKeys, dataKey);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("FAILED,NOT_ALLOWED", session.request("DELETE_COMP," + aliceId + "," + WEBSITE));
        }

        assertEquals(1, rowsForWebsite(COMPANY_VAULT, WEBSITE), "the entry is still there");
        assertEquals(2, rowsForWebsite(COMPANY_KEYS_FILE, WEBSITE), "the keys are still there");
        assertEquals(1, permissionRowsFor(WEBSITE), "the access row is still there");
        assertTrue(logLinesContaining("delete refused").size() == 1);
    }

    @Test
    void anAdministratorCanDeleteASharedEntryTheyDidNotSave() throws Exception {
        String adminId = createFirstAdmin();
        String secondAdminId = createEmployee("Second Admin", ALICE_PASSWORD);
        promoteToAdmin(secondAdminId);
        AccountKeyManager adminKeys = signIn(adminId, ADMIN_PASSWORD);
        byte[] dataKey = AccountKeyManager.newDataKey();

        saveSharedEntry(adminId, adminKeys, WEBSITE, "portal-user", "S3cret-portal", dataKey);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + secondAdminId + "," + ALICE_PASSWORD));
            assertEquals("SUCCESS,Shared password deleted.",
                    session.request("DELETE_COMP," + secondAdminId + "," + WEBSITE));
        }
        assertEquals(0, rowsForWebsite(COMPANY_VAULT, WEBSITE));
        assertEquals(0, rowsForWebsite(COMPANY_KEYS_FILE, WEBSITE));
    }

    @Test
    void anOlderSharedEntryCanBeDeletedByAnAdministratorOnly() throws Exception {
        String adminId = createFirstAdmin();
        String aliceId = createEmployee("Alice Employee", ALICE_PASSWORD);
        Files.writeString(COMPANY_VAULT, "old.example,legacyEncUser,legacyEncPass\n", StandardCharsets.UTF_8);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + aliceId + "," + ALICE_PASSWORD));
            assertEquals("FAILED,NOT_ALLOWED", session.request("DELETE_COMP," + aliceId + ",old.example"),
                    "an entry with no recorded author is not an employee's to delete");
        }
        assertEquals(1, rowsForWebsite(COMPANY_VAULT, "old.example"));

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("SUCCESS,Shared password deleted.",
                    session.request("DELETE_COMP," + adminId + ",old.example"));
        }
        assertEquals(0, rowsForWebsite(COMPANY_VAULT, "old.example"));
    }

    @Test
    void deletingAMissingEntryIsReportedPlainly() throws Exception {
        String adminId = createFirstAdmin();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("NOT_FOUND,No shared password for that website.",
                    session.request("DELETE_COMP," + adminId + ",nothing.example"));
            assertEquals("NOT_FOUND,No saved password for that website.",
                    session.request("DELETE_PERS," + adminId + ",nothing.example"));
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String createFirstAdmin() throws IOException {
        if (firstAdminId != null) {
            return firstAdminId;
        }
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            firstAdminId = reply.substring("SUCCESS,".length());
        }
        return firstAdminId;
    }

    private static String createEmployee(String fullName, String password) throws IOException {
        String adminId = createFirstAdmin();
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("REGISTER," + password + "," + fullName);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    private static void promoteToAdmin(String userId) throws IOException {
        Path usersFile = DATA_DIR.resolve("users.txt");
        List<String> rewritten = new ArrayList<>();
        for (String line : Files.readAllLines(usersFile, StandardCharsets.UTF_8)) {
            String[] fields = line.split(",");
            if (fields.length >= 4 && fields[0].equalsIgnoreCase(userId)) {
                fields[3] = "ADMIN";
                rewritten.add(String.join(",", fields));
            } else {
                rewritten.add(line);
            }
        }
        Files.write(usersFile, rewritten, StandardCharsets.UTF_8);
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

    private static int rowsForWebsite(Path file, String website) throws IOException {
        if (!Files.exists(file)) {
            return 0;
        }
        int rows = 0;
        for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            if (line.toLowerCase().startsWith(website.toLowerCase() + ",")) {
                rows++;
            }
        }
        return rows;
    }

    private static int permissionRowsFor(String website) throws IOException {
        if (!Files.exists(PERMISSIONS_FILE)) {
            return 0;
        }
        int rows = 0;
        for (String line : Files.readAllLines(PERMISSIONS_FILE, StandardCharsets.UTF_8)) {
            String[] fields = line.split(",");
            if (fields.length >= 2 && fields[1].equalsIgnoreCase(website)) {
                rows++;
            }
        }
        return rows;
    }

    private static List<String> logLinesContaining(String needle) throws IOException {
        if (!Files.exists(AUDIT_LOG_FILE)) {
            return List.of();
        }
        try (Stream<String> lines = Files.lines(AUDIT_LOG_FILE, StandardCharsets.UTF_8)) {
            return lines.filter(line -> line.contains(needle)).collect(Collectors.toList());
        }
    }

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
