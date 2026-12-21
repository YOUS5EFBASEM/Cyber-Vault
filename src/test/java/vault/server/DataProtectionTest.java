package vault.server;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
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
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the vault does with the files it writes: they belong to the account that runs the server and
 * nobody else, and the audit log never grows without limit.
 *
 * <p>The permission checks run on a file system that has POSIX permissions. On Windows the server
 * sets the equivalent access list, which cannot be read the same way from a test, so those checks are
 * skipped there rather than pretending they passed.
 */
class DataProtectionTest {

    private static final String ADMIN_PASSWORD = "adminpass123";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path AUDIT_LOG;

    private static ServerSocket serverSocket;
    private static Thread acceptor;
    private static int port;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-data-protection-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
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
        }, "vault-data-protection-test-acceptor");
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
    void theDataFolderAndTheFilesInItBelongToTheOwnerOnly() throws Exception {
        assumePosix();
        String adminId = createFirstAdmin();
        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
            session.request("SAVE_PERS," + adminId + ",example.com,ZW5jLXVzZXI=,ZW5jLXBhc3M=");
        }

        assertEquals("rwx------", permissionsOf(DATA_DIR), "the data folder");
        for (String name : new String[]{"users.txt", "audit_log.txt", "personal_vault.txt"}) {
            Path file = DATA_DIR.resolve(name);
            assertTrue(Files.exists(file), name + " should exist after signing in");
            assertEquals("rw-------", permissionsOf(file), name);
        }
    }

    @Test
    void theTlsMaterialBelongsToTheOwnerOnly() throws Exception {
        assumePosix();
        createFirstAdmin();

        Path tlsDirectory = TEMP_HOME.resolve(".vaultsecurity").resolve("tls");
        assertTrue(Files.isDirectory(tlsDirectory), "the certificate folder exists after the first connection");
        assertEquals("rwx------", permissionsOf(tlsDirectory), "the certificate folder");
        List<Path> files;
        try (Stream<Path> listing = Files.list(tlsDirectory)) {
            files = listing.collect(Collectors.toList());
        }
        for (Path file : files) {
            assertEquals("rw-------", permissionsOf(file), file.getFileName().toString());
        }
    }

    @Test
    void theAuditLogMovesAsideInsteadOfGrowingForever() throws Exception {
        String adminId = createFirstAdmin();

        // A log that is already past the limit, the way a long-lived vault would leave it.
        Files.createDirectories(DATA_DIR);
        StringBuilder filler = new StringBuilder();
        for (int i = 0; i < 20000; i++) {
            filler.append("[2026-01-01 00:00:00] old line ").append(i).append('\n');
        }
        Files.write(AUDIT_LOG, filler.toString().getBytes(StandardCharsets.UTF_8));
        long before = Files.size(AUDIT_LOG);
        assertTrue(before > 512 * 1024, "the test log starts over the limit: " + before);

        try (Session session = new Session()) {
            assertEquals("SUCCESS,ADMIN", session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD));
        }

        Path previous = DATA_DIR.resolve("audit_log.1.txt");
        assertTrue(Files.exists(previous), "the old log is kept as one previous file");
        assertEquals(before, Files.size(previous), "the previous file is the whole old log");
        assertTrue(Files.size(AUDIT_LOG) < 512 * 1024, "the new log starts small");
        assertTrue(Files.readString(AUDIT_LOG, StandardCharsets.UTF_8).contains("signed in"),
                "the new log carries on with the new entries");
        assertFalse(Files.readString(AUDIT_LOG, StandardCharsets.UTF_8).contains("old line"),
                "nothing from the old log is carried into the new one");
    }

    @Test
    void thePreviousLogAlsoBelongsToTheOwnerOnly() throws Exception {
        assumePosix();
        String adminId = createFirstAdmin();
        Files.createDirectories(DATA_DIR);
        Files.write(AUDIT_LOG, new byte[600 * 1024]);
        try (Session session = new Session()) {
            session.request("LOGIN," + adminId + "," + ADMIN_PASSWORD);
        }
        assertEquals("rw-------", permissionsOf(DATA_DIR.resolve("audit_log.1.txt")), "the previous log");
        assertEquals("rw-------", permissionsOf(AUDIT_LOG), "the new log");
    }

    // ---------------------------------------------------------------- helpers

    private static void assumePosix() {
        boolean posix;
        try {
            posix = Files.getFileStore(Path.of(System.getProperty("user.home")))
                    .supportsFileAttributeView("posix");
        } catch (IOException e) {
            posix = false;
        }
        Assumptions.assumeTrue(posix, "POSIX permissions are not available on this file system");
    }

    private static String permissionsOf(Path path) throws IOException {
        Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(path);
        return PosixFilePermissions.toString(permissions);
    }

    private static String createFirstAdmin() throws IOException {
        try (Session session = new Session()) {
            String reply = session.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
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
