package vault.server;

import vault.testing.TlsTestSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.security.AccountKeyManager;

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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Who gets which role when an account is created.
 *
 * <p>A brand-new vault has no administrator yet, so its first account, created on the server's own
 * machine, becomes one. Once the vault has accounts, signing up is open to anyone who can reach the
 * server, and every account created that way is a plain employee, whoever asks: a signed-in admin
 * gets an employee, a signed-in employee gets an employee, and an anonymous connection gets an
 * employee. Nothing but the very first account can ever come out as an administrator.
 *
 * <p>Runs headless against a real {@link ClientHandler} over loopback with fake accounts and a
 * throwaway data directory.
 */
class RegistrationPolicyTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path USERS_FILE;
    private static final Path AUDIT_LOG_FILE;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-registration-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
        USERS_FILE = DATA_DIR.resolve("users.txt");
        AUDIT_LOG_FILE = DATA_DIR.resolve("audit_log.txt");
    }

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;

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
        }, "vault-registration-test-acceptor");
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
    void theFirstAccountOnABrandNewVaultBecomesTheAdministrator() throws Exception {
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String adminId = reply.substring("SUCCESS,".length());
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
        }
        assertTrue(logLinesContaining("First account created as the administrator").size() == 1,
                "the bootstrap is recorded once in the audit log");
    }

    @Test
    void anyoneCanSignUpOnceTheVaultHasAccountsButTheAccountWaitsForApproval() throws Exception {
        createFirstAdmin();
        int accountsBefore = accountRowCount();

        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Walk In");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String walkInId = reply.substring("SUCCESS,".length());

            assertEquals("DENIED,ACCOUNT_PENDING",
                    session.request("LOGIN," + walkInId + "," + EMPLOYEE_PASSWORD),
                    "a sign-up cannot sign in until an administrator lets it in");
        }

        assertEquals(accountsBefore + 1, accountRowCount(), "signing up must create exactly one account");
        assertEquals(1, logLinesContaining("SIGN-UP").size(),
                "the audit log records that the account was not created by an admin");
    }

    @Test
    void anAdministratorCreatesAnEmployeeAccount() throws Exception {
        String adminId = createFirstAdmin();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String employeeId = reply.substring("SUCCESS,".length());

            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
        }
        assertTrue(logLinesContaining("created a new employee account").size() == 1);
    }

    @Test
    void aNewEmployeeCanStillRegisterKeyMaterialAtFirstSignIn() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId;
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            employeeId = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee")
                    .substring("SUCCESS,".length());
        }

        AccountKeyManager fresh = AccountKeyManager.createNew(EMPLOYEE_PASSWORD);
        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            assertEquals("NO_KEY", session.request("GET_MY_KEY"));
            assertEquals("SUCCESS", session.request("SET_MY_KEY," + employeeId + ","
                    + fresh.getKeySaltBase64() + "," + fresh.getPublicKeyBase64() + ","
                    + fresh.getWrappedPrivateKeyBase64()));
            assertTrue(session.request("GET_MY_KEY").startsWith("MY_KEY,"));
        }
    }

    @Test
    void aSignedInEmployeeSigningSomeoneUpCreatesAWaitingAccount() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId;
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            employeeId = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee")
                    .substring("SUCCESS,".length());
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Second Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String secondId = reply.substring("SUCCESS,".length());

            assertEquals("DENIED,ACCOUNT_PENDING", session.request("LOGIN," + secondId + "," + EMPLOYEE_PASSWORD),
                    "an account created from an employee session waits for approval like any other");
        }
        assertEquals(1, logLinesContaining("SIGN-UP").size(),
                "the account created from an employee session is logged as a sign-up, not an admin action");
        assertEquals(1, logLinesContaining("ADMIN ACTION").size(),
                "the admin-created account is logged as an admin action");
    }

    @Test
    void theAdminCreateUserCommandStillWorks() throws Exception {
        String adminId = createFirstAdmin();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("ADMIN_CREATE_USER," + adminId + "," + EMPLOYEE_PASSWORD + ",Bob Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String bobId = reply.substring("SUCCESS,".length());
            assertEquals("SUCCESS,USER", session.request("LOGIN," + bobId + "," + EMPLOYEE_PASSWORD));
        }
    }

    @Test
    void aShortPasswordIsStillRefusedBeforeAnythingIsWritten() throws Exception {
        String adminId = createFirstAdmin();
        int accountsBefore = accountRowCount();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FAILED,PASSWORD_TOO_SHORT", session.request("REGISTER,short77,Short Pass"));
        }
        assertEquals(accountsBefore, accountRowCount());
    }

    // ---------------------------------------------------------------- helpers

    private static String createFirstAdmin() throws IOException {
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    private static int accountRowCount() throws IOException {
        if (!Files.exists(USERS_FILE)) {
            return 0;
        }
        int rows = 0;
        for (String line : Files.readAllLines(USERS_FILE, StandardCharsets.UTF_8)) {
            if (!line.isBlank()) {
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
