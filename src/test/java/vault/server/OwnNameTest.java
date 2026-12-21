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
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The name shown in the top bar of the signed-in screen.
 *
 * <p>Whoever is signed in can ask for their own name and gets only that. Nobody can use it to read
 * anyone else's, and a connection that has not signed in gets nothing at all.
 *
 * <p>Runs headless against a real {@link ClientHandler} over loopback with fake accounts and a
 * throwaway data directory.
 */
class OwnNameTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String EMPLOYEE_PASSWORD = "employeepass1";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-own-name-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
    }

    private static ServerSocket serverSocket;
    private static int port;

    @BeforeAll
    static void startServer() throws IOException {
        Files.createDirectories(DATA_DIR);
        serverSocket = TlsTestSupport.loopbackServer();
        port = serverSocket.getLocalPort();
        Thread acceptor = new Thread(() -> {
            while (!serverSocket.isClosed()) {
                try {
                    Socket socket = serverSocket.accept();
                    new ClientHandler(socket).start();
                } catch (IOException e) {
                    return;
                }
            }
        }, "vault-own-name-test-acceptor");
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
            for (Path path : entries.toList()) {
                deleteRecursively(path);
            }
        }
    }

    @Test
    void everyoneSeesTheirOwnNameAndNobodyElses() throws Exception {
        String adminId;
        try (Session session = new Session()) {
            adminId = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin")
                    .substring("SUCCESS,".length());
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertEquals("MY_NAME,System Admin", session.request("MY_NAME"));
        }

        String employeeId;
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            employeeId = session.request("ADMIN_CREATE_USER," + adminId + "," + EMPLOYEE_PASSWORD + ",Alice Employee")
                    .substring("SUCCESS,".length());
        }

        try (Session session = new Session()) {
            assertEquals("SUCCESS,USER", session.request("LOGIN," + employeeId + "," + EMPLOYEE_PASSWORD));
            assertEquals("MY_NAME,Alice Employee", session.request("MY_NAME"),
                    "an employee sees their own name, not the administrator's");
        }
    }

    @Test
    void aConnectionThatHasNotSignedInGetsNoName() throws Exception {
        try (Session session = new Session()) {
            String reply = session.request("MY_NAME");
            assertFalse(reply.startsWith("MY_NAME,"), reply);
            assertTrue(reply.startsWith("DENIED,"), reply);
        }
    }

    @Test
    void theNameIsReadFromTheAccountAndNotFromTheRequest() throws Exception {
        try (Session session = new Session()) {
            String adminId = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin")
                    .substring("SUCCESS,".length());
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            assertTrue(session.request("MY_NAME").equals("MY_NAME,System Admin"));
            // Asking for somebody else's name is not something this command can do: it takes no id.
            assertFalse(session.request("MY_NAME," + adminId).startsWith("MY_NAME,"));
        }
    }

    // ---------------------------------------------------------------- helpers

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
        try (Stream<Path> entries = Files.walk(path)) {
            for (Path entry : entries.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(entry);
            }
        }
    }
}
