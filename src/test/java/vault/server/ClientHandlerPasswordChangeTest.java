package vault.server;

import vault.testing.TlsTestSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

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
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins the server-side rule that a password change must never run while the company vault
 * holds entries: company entries are encrypted with the author's password-derived key, so a
 * password change would make them permanently unreadable.
 *
 * Runs headless against a real ClientHandler over loopback, with a throwaway data directory
 * created under a temporary "user.home" and fake accounts/entries only.
 */
class ClientHandlerPasswordChangeTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String OLD_PASSWORD = "oldpass123";
    private static final String NEW_PASSWORD = "newpass456";
    private static final String SHORT_PASSWORD = "short77";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path USERS_FILE;
    private static final Path PERSONAL_VAULT;
    private static final Path COMPANY_VAULT;
    private static final Path PERMISSIONS_FILE;
    private static final Path AUDIT_LOG_FILE;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-handler-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        // ClientHandler and AESCipher resolve their data directories from user.home when they load.
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        // Ask the handler itself where it keeps data, so this test always agrees with the running
        // server even when another test class loaded ClientHandler first.
        DATA_DIR = ClientHandler.getDataDirectory();
        USERS_FILE = DATA_DIR.resolve("users.txt");
        PERSONAL_VAULT = DATA_DIR.resolve("personal_vault.txt");
        COMPANY_VAULT = DATA_DIR.resolve("company_vault.txt");
        PERMISSIONS_FILE = DATA_DIR.resolve("permissions.txt");
        AUDIT_LOG_FILE = DATA_DIR.resolve("audit_log.txt");
    }

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    /** The first account on a fresh vault is its administrator; remembered for the running test. */
    private static String firstAdminId;

    @BeforeAll
    static void startServer() throws IOException {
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
        }, "vault-test-acceptor");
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
        deleteRecursively(USERS_FILE);
        deleteRecursively(PERSONAL_VAULT);
        deleteRecursively(COMPANY_VAULT);
        deleteRecursively(PERMISSIONS_FILE);
        deleteRecursively(AUDIT_LOG_FILE);
        deleteRecursively(DATA_DIR.resolve("users_temp.txt"));
        deleteRecursively(DATA_DIR.resolve("backups"));
    }

    @Test
    void aPasswordChangeWorksWhileCompanyVaultHoldsEntries() throws Exception {
        String userId = registerUser();
        assertEquals("SUCCESS", savePersonalEntry(userId, "mail.example", "encUserPayload", "encPassPayload"));
        Files.writeString(COMPANY_VAULT, "portal.example,companyEncUser,companyEncPass\n", StandardCharsets.UTF_8);

        byte[] personalBefore = Files.readAllBytes(PERSONAL_VAULT);

        String[] replies = transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + NEW_PASSWORD
        );

        assertEquals("SUCCESS,USER", replies[0]);
        assertEquals("SUCCESS", replies[1], "shared entries no longer block a password change");
        assertArrayEquals(personalBefore, Files.readAllBytes(PERSONAL_VAULT),
                "personal entries must not be rewritten: they are under the account's own vault key");

        assertEquals("FAILED", transact("LOGIN," + userId + "," + OLD_PASSWORD)[0], "old password must be gone");
        assertEquals("SUCCESS,USER", transact("LOGIN," + userId + "," + NEW_PASSWORD)[0]);
    }

    @Test
    void aPasswordChangeIsAuditedOnceWithoutSecrets() throws Exception {
        String userId = registerUser();
        Files.writeString(COMPANY_VAULT, "portal.example,companyEncUser,companyEncPass\n", StandardCharsets.UTF_8);

        assertEquals("SUCCESS", transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + NEW_PASSWORD
        )[1]);

        String log = Files.readString(AUDIT_LOG_FILE, StandardCharsets.UTF_8);
        assertEquals(1, log.lines().filter(line -> line.contains("Password changed for " + userId)).count(),
                "exactly one line records the change");
        assertFalse(log.contains(OLD_PASSWORD), "no password may reach the log");
        assertFalse(log.contains(NEW_PASSWORD), "no password may reach the log");
    }

    @Test
    void aMalformedCompanyRowDoesNotBlockTheChange() throws Exception {
        String userId = registerUser();
        Files.writeString(COMPANY_VAULT, "this-line-is-not-a-valid-row\n", StandardCharsets.UTF_8);

        assertEquals("SUCCESS", transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + NEW_PASSWORD
        )[1]);
        assertEquals("SUCCESS,USER", transact("LOGIN," + userId + "," + NEW_PASSWORD)[0]);
    }

    @Test
    void anUnreadableCompanyVaultDoesNotBlockTheChange() throws Exception {
        String userId = registerUser();
        // A directory where the company vault file should be: nothing can read it, and it no longer
        // matters, because a password change touches no shared entry.
        Files.createDirectory(COMPANY_VAULT);

        assertEquals("SUCCESS", transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + NEW_PASSWORD
        )[1]);
        assertEquals("SUCCESS,USER", transact("LOGIN," + userId + "," + NEW_PASSWORD)[0]);
    }

    @Test
    void passwordChangeSucceedsWhenCompanyVaultHasNoRows() throws Exception {
        String userId = registerUser();
        assertEquals("SUCCESS", savePersonalEntry(userId, "mail.example", "encUserPayload", "encPassPayload"));
        // Only blank rows: nothing shared is stored, so the change is allowed.
        Files.writeString(COMPANY_VAULT, "\n   \n\t\n", StandardCharsets.UTF_8);

        byte[] personalBefore = Files.readAllBytes(PERSONAL_VAULT);

        String[] replies = transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + NEW_PASSWORD
        );

        assertEquals("SUCCESS,USER", replies[0]);
        assertEquals("SUCCESS", replies[1]);
        assertArrayEquals(personalBefore, Files.readAllBytes(PERSONAL_VAULT), "personal entries are not rewritten");

        assertEquals("FAILED", transact("LOGIN," + userId + "," + OLD_PASSWORD)[0], "old password must stop working");
        assertEquals("SUCCESS,USER", transact("LOGIN," + userId + "," + NEW_PASSWORD)[0], "new password must work");
    }

    @Test
    void passwordChangeSucceedsWhenCompanyVaultFileIsAbsent() throws Exception {
        String userId = registerUser();

        String[] replies = transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + NEW_PASSWORD
        );

        assertEquals("SUCCESS", replies[1]);
        assertEquals("SUCCESS,USER", transact("LOGIN," + userId + "," + NEW_PASSWORD)[0]);
    }

    @Test
    void wrongCurrentPasswordIsStillRejectedAndSkipsTheCompanyVaultCheck() throws Exception {
        String userId = registerUser();
        Files.writeString(COMPANY_VAULT, "portal.example,companyEncUser,companyEncPass\n", StandardCharsets.UTF_8);
        byte[] usersBefore = Files.readAllBytes(USERS_FILE);

        String[] replies = transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + ",wrongpass999," + NEW_PASSWORD
        );

        assertEquals("FAILED", replies[1]);
        assertArrayEquals(usersBefore, Files.readAllBytes(USERS_FILE));
        assertTrue(auditLinesContaining("Password changed for").isEmpty(),
                "the company vault check runs only after the old password is verified");
    }

    @Test
    void shortNewPasswordIsStillRejectedBeforeAnyChange() throws Exception {
        String userId = registerUser();
        byte[] usersBefore = Files.readAllBytes(USERS_FILE);

        String[] replies = transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "UPDATE_PASS," + userId + "," + OLD_PASSWORD + "," + SHORT_PASSWORD
        );

        assertEquals("FAILED,PASSWORD_TOO_SHORT", replies[1]);
        assertArrayEquals(usersBefore, Files.readAllBytes(USERS_FILE));
    }

    // ---------- helpers ----------

    /** Account creation is admin-only: the vault's first admin creates the employee under test. */
    private static String registerUser() throws IOException {
        if (firstAdminId == null) {
            String reply = transact("REGISTER," + ADMIN_PASSWORD + ",System Admin")[0];
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "first account creation failed: " + reply);
            firstAdminId = reply.substring("SUCCESS,".length());
        }
        String[] replies = transact(
                "LOGIN," + firstAdminId + "," + ADMIN_PASSWORD,
                "REGISTER," + OLD_PASSWORD + ",Test Employee"
        );
        assertEquals("SUCCESS,ADMIN", replies[0]);
        assertTrue(replies[1].startsWith("SUCCESS,EMP-"), "employee creation failed: " + replies[1]);
        return replies[1].substring("SUCCESS,".length());
    }

    private static String savePersonalEntry(String userId, String website, String encUser, String encPass) throws IOException {
        return transact(
                "LOGIN," + userId + "," + OLD_PASSWORD,
                "SAVE_PERS," + userId + "," + website + "," + encUser + "," + encPass
        )[1];
    }

    private static String[] transact(String... commands) throws IOException {
        try (Socket socket = TlsTestSupport.loopbackClient(port)) {
            socket.setSoTimeout(20000);
            try (BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8)
            ); PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true
            )) {
                String[] replies = new String[commands.length];
                for (int i = 0; i < commands.length; i++) {
                    out.println(commands[i]);
                    replies[i] = in.readLine();
                }
                return replies;
            }
        }
    }

    private static List<String> auditLinesContaining(String needle) throws IOException {
        if (!Files.exists(AUDIT_LOG_FILE)) {
            return List.of();
        }
        try (Stream<String> lines = Files.lines(AUDIT_LOG_FILE, StandardCharsets.UTF_8)) {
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
