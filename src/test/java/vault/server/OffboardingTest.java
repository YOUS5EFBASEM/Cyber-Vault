package vault.server;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Offboarding one employee: a single action takes back every shared password they could open, closes
 * the account so they cannot sign in again, tells the administrator which passwords to change, and
 * leaves one clear line in the log for the whole thing.
 *
 * <p>Runs headless over TLS against a real {@link ClientHandler} with a throwaway data directory.
 */
class OffboardingTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";
    private static final String OTHER_PASSWORD = "otherpass99";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path USERS_FILE;
    private static final Path PERMISSIONS_FILE;
    private static final Path COMPANY_KEYS_FILE;
    private static final Path AUDIT_LOG;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    private static String firstAdminId;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-offboarding-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
        USERS_FILE = DATA_DIR.resolve("users.txt");
        PERMISSIONS_FILE = DATA_DIR.resolve("permissions.txt");
        COMPANY_KEYS_FILE = DATA_DIR.resolve("company_keys.txt");
        AUDIT_LOG = DATA_DIR.resolve("audit_log.txt");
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
        }, "vault-offboarding-test-acceptor");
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
    void offboardingTakesBackEverySharedPasswordAndNamesThem() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        shareSite(employeeId, "bank.example.com");
        shareSite(employeeId, "mail.example.com");

        String reply = adminRequest("OFFBOARD_USER", employeeId);

        assertEquals("OFFBOARDED,2,bank.example.com;mail.example.com", reply,
                "the reply names every shared password that was taken back");
        assertFalse(read(PERMISSIONS_FILE).contains(employeeId),
                "no sharing row for the offboarded account is left behind");
        assertFalse(read(COMPANY_KEYS_FILE).contains(employeeId),
                "the keys behind those rows are gone too");
        assertTrue(adminRequest("GET_ALL_ACCOUNTS").contains(employeeId + "|Alice Employee|OFFBOARDED"),
                "the account shows as offboarded");
    }

    @Test
    void anOffboardedAccountCannotSignIn() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        shareSite(employeeId, "bank.example.com");
        assertEquals("OFFBOARDED,1,bank.example.com", adminRequest("OFFBOARD_USER", employeeId));

        try (Session session = new Session()) {
            assertEquals("DENIED,ACCOUNT_OFFBOARDED",
                    session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD),
                    "an offboarded account must never sign in again");
        }
    }

    @Test
    void theWholeOffboardingIsOneLineInTheLog() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        shareSite(employeeId, "bank.example.com");
        shareSite(employeeId, "mail.example.com");

        adminRequest("OFFBOARD_USER", employeeId);

        List<String> offboardingLines = new ArrayList<>();
        for (String line : Files.readAllLines(AUDIT_LOG, StandardCharsets.UTF_8)) {
            if (line.toLowerCase().contains("offboarded")) {
                offboardingLines.add(line);
            }
        }
        assertEquals(1, offboardingLines.size(), "one action, one line: " + offboardingLines);
        String line = offboardingLines.get(0);
        assertTrue(line.contains("Alice Employee"), line);
        assertTrue(line.contains(employeeId), line);
        assertTrue(line.contains("bank.example.com") && line.contains("mail.example.com"),
                "the line says which passwords were taken back: " + line);
        assertTrue(line.contains("2 password"), line);
    }

    @Test
    void someoneWhoHeldNothingStillOffboardsCleanly() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");

        assertEquals("OFFBOARDED,0,", adminRequest("OFFBOARD_USER", employeeId));

        try (Session session = new Session()) {
            assertEquals("DENIED,ACCOUNT_OFFBOARDED",
                    session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
        }
    }

    @Test
    void offboardingOnePersonLeavesEveryoneElseAlone() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        String otherId = createEmployee(adminId, OTHER_PASSWORD, "Bob Employee");
        shareSite(employeeId, "bank.example.com");
        shareSite(otherId, "bank.example.com");

        adminRequest("OFFBOARD_USER", employeeId);

        String sharing = read(PERMISSIONS_FILE);
        assertFalse(sharing.contains(employeeId), sharing);
        assertTrue(sharing.contains(otherId + ",bank.example.com"), sharing);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + otherId + "," + OTHER_PASSWORD),
                    "the other employee still signs in");
        }
    }

    @Test
    void onlyAnAdministratorCanOffboardAndNeverThemselves() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId, EMPLOYEE_PASSWORD, "Alice Employee");
        String otherId = createEmployee(adminId, OTHER_PASSWORD, "Bob Employee");

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            assertEquals("DENIED,Unauthorized", session.request("OFFBOARD_USER," + employeeId + "," + otherId),
                    "an employee cannot offboard anyone");
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("FAILED,CANNOT_OFFBOARD_SELF", session.request("OFFBOARD_USER," + adminId + "," + adminId));
            assertEquals("OFFBOARDED,0,", session.request("OFFBOARD_USER," + adminId + "," + employeeId));
            assertEquals("FAILED,ALREADY_OFFBOARDED", session.request("OFFBOARD_USER," + adminId + "," + employeeId),
                    "offboarding twice is refused rather than quietly repeated");
            assertEquals("FAILED,NO_SUCH_ACCOUNT", session.request("OFFBOARD_USER," + adminId + ",EMP-0000"));
        }
    }

    // ---------------------------------------------------------------- helpers

    /** Writes the sharing rows the way the vault stores them: id, website, timestamp. */
    private static void shareSite(String employeeId, String website) throws IOException {
        Files.createDirectories(DATA_DIR);
        String row = employeeId + "," + website + ",2026-01-01 00:00:00";
        Files.write(PERMISSIONS_FILE, (row + System.lineSeparator()).getBytes(StandardCharsets.UTF_8),
                java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        String keyRow = website + "," + employeeId + ",d3JhcHBlZC1rZXk=";
        Files.write(COMPANY_KEYS_FILE, (keyRow + System.lineSeparator()).getBytes(StandardCharsets.UTF_8),
                java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
    }

    private static String read(Path file) throws IOException {
        return Files.exists(file) ? Files.readString(file, StandardCharsets.UTF_8) : "";
    }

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
