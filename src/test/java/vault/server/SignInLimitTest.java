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
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guessing a password is braked on the server, not only in the window.
 *
 * <p>After five failed sign-ins for one id inside ten minutes, that id is paused for five minutes:
 * even the right password is refused, and the pause is written to the audit log. Counting is kept
 * in memory, so a server restart forgets it.
 *
 * <p>Runs headless over TLS against a real {@link ClientHandler} with fake accounts and a throwaway
 * data directory.
 */
class SignInLimitTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";
    private static final String WRONG_PASSWORD = "not-the-password";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path AUDIT_LOG_FILE;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;
    private static String firstAdminId;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-signin-limit-test-home");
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
        }, "vault-signin-limit-test-acceptor");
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
    void fiveWrongPasswordsPauseTheIdEvenForTheRightPassword() throws Exception {
        String adminId = createFirstAdmin();

        for (int attempt = 1; attempt <= 5; attempt++) {
            try (Session session = new Session()) {
                assertEquals("FAILED", session.request("LOGIN," + adminId + "," + WRONG_PASSWORD),
                        "wrong password attempt " + attempt);
            }
        }

        try (Session session = new Session()) {
            assertEquals("DENIED,TOO_MANY_ATTEMPTS", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD),
                    "the pause must hold even when the password is finally right");
        }
        assertEquals(1, logLinesContaining("Sign-in paused for").size(), "the pause is recorded once");
    }

    @Test
    void thePauseOnlyAffectsTheAccountThatWasGuessedAt() throws Exception {
        String adminId = createFirstAdmin();
        String employeeId = createEmployee(adminId);

        for (int attempt = 1; attempt <= 5; attempt++) {
            try (Session session = new Session()) {
                assertEquals("FAILED", session.request("LOGIN," + employeeId + "," + WRONG_PASSWORD));
            }
        }
        try (Session session = new Session()) {
            assertEquals("DENIED,TOO_MANY_ATTEMPTS", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD),
                    "another account is not affected");
        }
    }

    @Test
    void aSuccessfulSignInClearsTheCount() throws Exception {
        String adminId = createFirstAdmin();

        for (int attempt = 1; attempt <= 4; attempt++) {
            try (Session session = new Session()) {
                assertEquals("FAILED", session.request("LOGIN," + adminId + "," + WRONG_PASSWORD));
            }
        }
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
        }

        // Four more failures are a fresh count, not the sixth of the old one.
        for (int attempt = 1; attempt <= 4; attempt++) {
            try (Session session = new Session()) {
                assertEquals("FAILED", session.request("LOGIN," + adminId + "," + WRONG_PASSWORD));
            }
        }
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD),
                    "a sign-in in between starts the counting again");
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
            return firstAdminId;
        }
    }

    private static String createEmployee(String adminId) throws IOException {
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            String reply = session.request("REGISTER," + EMPLOYEE_PASSWORD + ",Alice Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            return reply.substring("SUCCESS,".length());
        }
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
            for (Path entry : walk.sorted(Comparator.reverseOrder()).collect(Collectors.toList())) {
                Files.deleteIfExists(entry);
            }
        }
    }
}
