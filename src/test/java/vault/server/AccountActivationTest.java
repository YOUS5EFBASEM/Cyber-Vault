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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Signing up is a request, not an account. A person who signs up on a vault that already has an
 * administrator is written down as waiting: the password is stored the same way as always, but the
 * account cannot sign in until an administrator activates it, and an administrator can throw the
 * request away instead. The first account on an empty vault is the exception, and an account an
 * administrator creates directly is usable straight away.
 *
 * <p>Runs headless against a real {@link ClientHandler} over loopback with fake accounts and a
 * throwaway data directory.
 */
class AccountActivationTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";
    private static final String FULL_NAME = "Youssef Basem Adly";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path USERS_FILE;
    private static final Path AUDIT_LOG_FILE;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-activation-test-home");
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
    /** The first account on a fresh vault; created once per test. */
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
        }, "vault-activation-test-acceptor");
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
    void aSignUpWaitsForApprovalAndCannotSignIn() throws Exception {
        String adminId = createFirstAdmin();

        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String waitingId = reply.substring("SUCCESS,".length());

            assertEquals("DENIED,ACCOUNT_PENDING",
                    session.request("LOGIN," + waitingId + "," + EMPLOYEE_PASSWORD),
                    "a waiting account must not be able to sign in");
            assertEquals("FAILED",
                    session.request("LOGIN," + waitingId + ",wrongpassword9"),
                    "a wrong password must not reveal anything about the account");
        }

        assertEquals(2, accountRowCount(), "the sign-up is written down");
        assertEquals(1, logLinesContaining("SIGN-IN BLOCKED").size(),
                "a blocked sign-in is recorded once");
        assertTrue(adminId.startsWith("EMP-"));
    }

    @Test
    void theWaitingListShowsTheFullNameAndTheId() throws Exception {
        createFirstAdmin();

        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME);
            String waitingId = reply.substring("SUCCESS,".length());

            String list = adminRequest("GET_PENDING_USERS");
            assertEquals("PENDING_LIST," + waitingId + "|" + FULL_NAME, list,
                    "the administrator sees the name that was typed and the employee id");
        }
    }

    @Test
    void anActivatedAccountCanSignInAsAnEmployee() throws Exception {
        createFirstAdmin();
        String waitingId;
        try (Session session = new Session()) {
            waitingId = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME)
                    .substring("SUCCESS,".length());
        }

        assertEquals("SUCCESS", adminRequest("ACTIVATE_USER", waitingId));

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + waitingId + "," + EMPLOYEE_PASSWORD),
                    "an activated account signs in as a normal employee");
        }
        assertEquals("PENDING_LIST", adminRequest("GET_PENDING_USERS"),
                "an activated account leaves the waiting list");
        assertEquals(1, logLinesContaining("activated the account").size());
    }

    @Test
    void aRejectedSignUpIsGone() throws Exception {
        createFirstAdmin();
        String waitingId;
        try (Session session = new Session()) {
            waitingId = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME)
                    .substring("SUCCESS,".length());
        }
        int accountsBefore = accountRowCount();

        assertEquals("SUCCESS", adminRequest("REJECT_USER", waitingId));

        try (Session session = new Session()) {
            assertEquals("FAILED", session.request("LOGIN," + waitingId + "," + EMPLOYEE_PASSWORD),
                    "a rejected account cannot sign in");
        }
        assertEquals(accountsBefore - 1, accountRowCount(), "a rejected account is removed");
        assertEquals("PENDING_LIST", adminRequest("GET_PENDING_USERS"));
        assertEquals(1, logLinesContaining("rejected the sign-up").size());
    }

    @Test
    void theFirstAccountOnAnEmptyVaultIsAnActiveAdministrator() throws Exception {
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + "," + FULL_NAME);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String adminId = reply.substring("SUCCESS,".length());

            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD),
                    "the first account works immediately, with no approval step");
            assertEquals("PENDING_LIST", session.request("GET_PENDING_USERS," + adminId));
        }
    }

    @Test
    void anAccountCreatedFromAdminToolsIsActiveImmediately() throws Exception {
        String adminId = createFirstAdmin();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("ADMIN_CREATE_USER," + adminId + "," + EMPLOYEE_PASSWORD + ",Bob Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String bobId = reply.substring("SUCCESS,".length());

            assertEquals("SUCCESS,USER", session.request("LOGIN," + bobId + "," + EMPLOYEE_PASSWORD),
                    "an account an administrator creates needs no approval");
        }
    }

    @Test
    void onlyAnAdministratorCanDecideAboutAWaitingAccount() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId;
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            employeeId = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee")
                    .substring("SUCCESS,".length());
            // that account was created by an administrator, so it is already active
        }
        String waitingId;
        try (Session session = new Session()) {
            waitingId = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME)
                    .substring("SUCCESS,".length());
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            assertEquals("DENIED,Unauthorized", session.request("ACTIVATE_USER," + employeeId + "," + waitingId));
            assertEquals("DENIED,Unauthorized", session.request("REJECT_USER," + employeeId + "," + waitingId));
            assertEquals("DENIED,Unauthorized", session.request("GET_PENDING_USERS," + employeeId));
        }
        try (Session session = new Session()) {
            assertEquals("DENIED,ACCOUNT_PENDING",
                    session.request("LOGIN," + waitingId + "," + EMPLOYEE_PASSWORD),
                    "the refused request changed nothing");
        }
    }

    @Test
    void aChosenEmployeeIdIsHonoured() throws Exception {
        createFirstAdmin();

        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME + ",4242");
            assertEquals("SUCCESS,EMP-4242", reply, "the four digits the person typed become the id");
        }
        assertEquals("PENDING_LIST,EMP-4242|" + FULL_NAME, adminRequest("GET_PENDING_USERS"));
    }

    @Test
    void aChosenEmployeeIdThatIsAlreadyUsedIsRefused() throws Exception {
        String adminId = createFirstAdmin();
        int accountsBefore = accountRowCount();

        try (Session session = new Session()) {
            String adminDigits = adminId.substring("EMP-".length());
            assertEquals("FAILED,EMPLOYEE_ID_TAKEN",
                    session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME + "," + adminDigits),
                    "an id that is already in use must be refused");
        }
        assertEquals(accountsBefore, accountRowCount(), "a refused sign-up must not create an account");
    }

    @Test
    void aBlankEmployeeIdIsAssignedAutomatically() throws Exception {
        createFirstAdmin();

        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME + ",");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            String assigned = reply.substring("SUCCESS,".length());
            assertEquals(8, assigned.length(), "the server assigns a four-digit id: " + assigned);
            assertTrue(assigned.substring(4).chars().allMatch(Character::isDigit), assigned);
        }
    }

    @Test
    void anEmployeeIdThatIsNotFourDigitsIsRefused() throws Exception {
        createFirstAdmin();
        int accountsBefore = accountRowCount();

        try (Session session = new Session()) {
            assertEquals("FAILED,INVALID_EMPLOYEE_ID",
                    session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME + ",12ab"));
            assertEquals("FAILED,INVALID_EMPLOYEE_ID",
                    session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME + ",12345"));
        }
        assertEquals(accountsBefore, accountRowCount(), "a refused sign-up must not create an account");
    }

    @Test
    void aChosenEmployeeIdCanSignInOnceActivated() throws Exception {
        createFirstAdmin();
        try (Session session = new Session()) {
            assertEquals("SUCCESS,EMP-7777",
                    session.request("REGISTER," + EMPLOYEE_PASSWORD + "," + FULL_NAME + ",7777"));
        }

        assertEquals("SUCCESS", adminRequest("ACTIVATE_USER", "EMP-7777"));

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN,EMP-7777," + EMPLOYEE_PASSWORD),
                    "the four digits the person chose work on the sign-in screen");
        }
    }

    // ---------------------------------------------------------------- helpers

    /** Runs one administrator command, with the administrator's own id as the caller, and returns the reply. */
    private static String adminRequest(String name, String... arguments) throws IOException {
        String adminId = createFirstAdmin();
        StringBuilder command = new StringBuilder(name).append(',').append(adminId);
        for (String argument : arguments) {
            command.append(',').append(argument);
        }
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            return session.request(command.toString());
        }
    }

    private static String createFirstAdmin() throws IOException {
        if (firstAdminId != null) {
            return firstAdminId;
        }
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            firstAdminId = reply.substring("SUCCESS,".length());
            return firstAdminId;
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
