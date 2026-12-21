package vault.server;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.client.ApiClient;
import vault.testing.TlsTestSupport;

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
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The account list an administrator sees, and locking an account.
 *
 * <p>Every account shows up with the name that was typed, its EMP-#### id and one of three states.
 * Locking stops that person signing in until an administrator unlocks them, an administrator cannot
 * switch themselves off, and the vault always keeps at least one administrator who can sign in.
 *
 * <p>Runs headless over TLS against a real {@link ClientHandler} with fake accounts and a throwaway
 * data directory.
 */
class AccountLockTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";
    private static final String OTHER_PASSWORD = "otherpass99";
    private static final String FULL_NAME = "Youssef Basem Adly";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path USERS_FILE;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    private static String firstAdminId;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-account-lock-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
        USERS_FILE = DATA_DIR.resolve("users.txt");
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
        }, "vault-account-lock-test-acceptor");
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
    void theAccountListShowsEveryStateWithTheNameAndTheId() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        String waitingId = signUpAnonymously(EMPLOYEE_PASSWORD, FULL_NAME);

        assertEquals("SUCCESS", adminRequest("LOCK_USER", employeeId));

        String list = adminRequest("GET_ALL_ACCOUNTS");
        assertTrue(list.contains(adminId + "|System Admin|ACTIVE"), list);
        assertTrue(list.contains(employeeId + "|Alice Employee|LOCKED"), list);
        assertTrue(list.contains(waitingId + "|" + FULL_NAME + "|PENDING"), list);
        assertEquals(3, accountCount(list), "every account is listed once");
    }

    @Test
    void aLockedAccountCannotSignIn() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");

        assertEquals("SUCCESS", adminRequest("LOCK_USER", employeeId));

        try (Session session = new Session()) {
            assertEquals("DENIED,ACCOUNT_LOCKED",
                    session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD),
                    "a locked account must not be able to sign in");
        }
    }

    @Test
    void unlockingBringsTheAccountBack() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        assertEquals("SUCCESS", adminRequest("LOCK_USER", employeeId));

        assertEquals("SUCCESS", adminRequest("UNLOCK_USER", employeeId));

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD),
                    "an unlocked account signs in again");
        }
    }

    @Test
    void anAdministratorCannotLockTheirOwnAccount() throws Exception {
        String adminId = createFirstAdmin();

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FAILED,CANNOT_LOCK_SELF", session.request("LOCK_USER," + adminId + "," + adminId));
        }
        assertTrue(adminRequest("GET_ALL_ACCOUNTS").contains(adminId + "|System Admin|ACTIVE"),
                "the administrator is still active");
    }

    @Test
    void theVaultAlwaysKeepsOneActiveAdministrator() throws Exception {
        String adminId = createFirstAdmin();
        // A second administrator, written the way the vault stores accounts.
        String otherAdminId = createEmployee(adminId, OTHER_PASSWORD, "Second Admin");
        setAccountColumn(otherAdminId, 3, "ADMIN");

        // One of the two can be locked, and the other still gets in.
        assertEquals("SUCCESS", adminRequest("LOCK_USER", otherAdminId));
        try (Session session = new Session()) {
            assertEquals("DENIED,ACCOUNT_LOCKED", session.request("LOGIN," + otherAdminId + "," + OTHER_PASSWORD));
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
        }

        // The guard itself: while a session is open, the stored row stops being an administrator, so
        // the account being locked is the last one that could still sign in as an administrator.
        String thirdId = createEmployee(adminId, OTHER_PASSWORD, "Third Person");
        setAccountColumn(thirdId, 3, "ADMIN");
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            setAccountColumn(adminId, 3, "USER");
            assertEquals("FAILED,LAST_ADMIN", session.request("LOCK_USER," + adminId + "," + thirdId),
                    "the last administrator who can sign in must not be locked");
        }
        setAccountColumn(adminId, 3, "ADMIN");
        assertTrue(adminRequest("GET_ALL_ACCOUNTS").contains(thirdId + "|Third Person|ACTIVE"));
    }

    @Test
    void anEmployeeCannotLockOrUnlockAnyone() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        String otherId = createEmployee(adminId, OTHER_PASSWORD, "Bob Employee");

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            assertEquals("DENIED,Unauthorized", session.request("LOCK_USER," + employeeId + "," + otherId));
            assertEquals("DENIED,Unauthorized", session.request("UNLOCK_USER," + employeeId + "," + otherId));
            assertEquals("DENIED,Unauthorized", session.request("GET_ALL_ACCOUNTS," + employeeId));
        }
        assertTrue(adminRequest("GET_ALL_ACCOUNTS").contains(otherId + "|Bob Employee|ACTIVE"),
                "nothing changed");
    }

    // ---------------------------------------------------------------- helpers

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

    private static String createEmployee(String adminId, String password, String fullName) throws IOException {
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("REGISTER," + password + "," + fullName);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    private static String signUpAnonymously(String password, String fullName) throws IOException {
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + password + "," + fullName);
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    /** Changes one column of one stored account, so a test can set up a state the app cannot create. */
    private static void setAccountColumn(String id, int column, String value) throws IOException {
        List<String> lines = new ArrayList<>();
        for (String line : Files.readAllLines(USERS_FILE, StandardCharsets.UTF_8)) {
            if (line.isBlank()) {
                continue;
            }
            String[] parts = line.split(",", -1);
            if (parts.length >= 4 && parts[0].equalsIgnoreCase(id)) {
                if (parts.length <= column) {
                    String[] grown = new String[column + 1];
                    System.arraycopy(parts, 0, grown, 0, parts.length);
                    for (int i = parts.length; i < grown.length; i++) {
                        grown[i] = "ACTIVE";
                    }
                    parts = grown;
                }
                parts[column] = value;
                lines.add(String.join(",", parts));
            } else {
                lines.add(line);
            }
        }
        Files.write(USERS_FILE, lines, StandardCharsets.UTF_8);
    }

    private static int accountCount(String list) {
        String[] parts = list.split(",", -1);
        return Math.max(0, parts.length - 1);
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
            for (Path entry : walk.sorted(Comparator.reverseOrder()).collect(Collectors.toList())) {
                Files.deleteIfExists(entry);
            }
        }
    }
}
