package vault.client;

import vault.testing.TlsTestSupport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.client.ApiClient.ApiException;
import vault.core.ReplyFraming;
import vault.server.ClientHandler;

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
import java.nio.file.StandardOpenOption;
import java.util.Comparator;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Big replies: a personal vault and an audit log both far past the old single-line limit must still
 * load completely, and an oversized request must still be refused.
 *
 * <p>Uses the real client ({@link ApiClient}) against a real {@link ClientHandler} over loopback,
 * with fake accounts, fake entries and a throwaway data directory.
 */
class LargeReplyTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final int ENTRY_COUNT = 80;
    private static final int LOG_LINE_COUNT = 400;
    private static final String OLD_LIMIT_NOTE = "the old limit was 8192 characters";

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path AUDIT_LOG_FILE;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-large-reply-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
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
        }, "vault-large-reply-test-acceptor");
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
    void aPersonalVaultWellPastTheOldLimitLoadsCompletely() throws Exception {
        String adminId = createAdminAndFillVault();

        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            String reply = api.request("GET_ALL_PERS," + adminId);
            assertTrue(reply.length() > 8192, "this reply is well past the old limit, " + OLD_LIMIT_NOTE);
            assertTrue(reply.startsWith("ALL_PERS,"), "the payload keeps its usual shape");
            assertEquals(ENTRY_COUNT, entryCount(reply), "every entry comes back, not just the first few");
            assertTrue(reply.contains("site-00.example") && reply.contains("site-79.example"),
                    "the first and the last entry are both present");
        }
    }

    @Test
    void anAuditLogWellPastTheOldLimitLoadsCompletely() throws Exception {
        String adminId = createAdminAndFillVault();
        appendLogLines(LOG_LINE_COUNT);

        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            String reply = api.request("GET_LOGS," + adminId);
            assertTrue(reply.length() > 8192, "this reply is well past the old limit, " + OLD_LIMIT_NOTE);
            assertTrue(reply.startsWith("LOGS,"));
            assertTrue(reply.contains("log-line-0000"), "the oldest line is still there");
            assertTrue(reply.contains("log-line-0399"), "the newest line is still there");
        }
    }

    @Test
    void aLongReplyArrivesAsAnAnnouncedSetOfLines() throws Exception {
        String adminId = createAdminAndFillVault();

        try (Socket socket = TlsTestSupport.loopbackClient(port)) {
            socket.setSoTimeout(20000);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);

            out.println("LOGIN," + adminId + "," + ADMIN_PASSWORD);
            assertEquals("SUCCESS,ADMIN", in.readLine());

            out.println("GET_ALL_PERS," + adminId);
            String header = in.readLine();
            int chunks = ReplyFraming.parseHeader(header);
            assertTrue(chunks > 1, "a long reply is announced, not sent as one line: " + header);

            StringBuilder reply = new StringBuilder();
            for (int i = 0; i < chunks; i++) {
                String chunk = in.readLine();
                assertTrue(chunk != null, "chunk " + i + " must arrive");
                assertTrue(chunk.length() <= ReplyFraming.CHUNK_CHARS, "no line is longer than a chunk");
                reply.append(chunk);
            }
            assertTrue(reply.toString().startsWith("ALL_PERS,"));
            assertEquals(ENTRY_COUNT, entryCount(reply.toString()),
                    "joining the lines back gives exactly the reply a short one would have been");
        }
    }

    @Test
    void aShortReplyIsStillASingleLine() throws Exception {
        String adminId = createAdminAndFillVault();

        try (Socket socket = TlsTestSupport.loopbackClient(port)) {
            socket.setSoTimeout(20000);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
            PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);

            out.println("LOGIN," + adminId + "," + ADMIN_PASSWORD);
            assertEquals("SUCCESS,ADMIN", in.readLine());

            out.println("STATS," + adminId + ",NONE");
            String reply = in.readLine();
            assertTrue(reply.startsWith("STATS,"), "a short reply is unchanged: " + reply);
            assertEquals(-1, ReplyFraming.parseHeader(reply), "and it is not framed");
        }
    }

    @Test
    void anOversizedRequestIsStillRefusedAndTheSessionSurvives() throws Exception {
        String adminId = createAdminAndFillVault();
        String tooLong = "A".repeat(ReplyFraming.MAX_LINE_CHARS + 500);

        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));

            ApiException refused = assertThrows(ApiException.class,
                    () -> api.request("SAVE_PERS," + adminId + ",big.example," + tooLong + ",x"));
            assertTrue(refused.getMessage().toLowerCase().contains("too large"), refused.getMessage());

            assertTrue(api.request("STATS," + adminId + ",NONE").startsWith("STATS,"),
                    "the refused request does not end the session");
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String createAdminAndFillVault() throws Exception {
        String adminId;
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), reply);
            adminId = reply.substring("SUCCESS,".length());
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));

            for (int i = 0; i < ENTRY_COUNT; i++) {
                String website = String.format("site-%02d.example", i);
                // Opaque payloads of realistic length: this test is about reply size, not crypto.
                String encUser = fakeCipherText("user" + i + "@example.com");
                String encPass = fakeCipherText("S3cret-password-for-entry-" + i);
                assertEquals("SUCCESS", api.request("SAVE_PERS," + adminId + "," + website + ","
                        + encUser + "," + encPass), "saving entry " + website);
            }
        }
        return adminId;
    }

    private static String fakeCipherText(String plainText) {
        return java.util.Base64.getEncoder().encodeToString(
                (plainText + "|" + "p".repeat(50)).getBytes(StandardCharsets.UTF_8));
    }

    private static int entryCount(String allPersReply) {
        String body = allPersReply.substring("ALL_PERS,".length());
        int count = 0;
        for (String item : body.split(";;")) {
            if (!item.isEmpty()) {
                count++;
            }
        }
        return count;
    }

    private static void appendLogLines(int count) throws IOException {
        StringBuilder block = new StringBuilder();
        for (int i = 0; i < count; i++) {
            block.append("[2026-12-20 08:00:00] log-line-")
                    .append(String.format("%04d", i))
                    .append(" padded so the audit log is comfortably past the old limit: ")
                    .append("x".repeat(60))
                    .append(System.lineSeparator());
        }
        Files.writeString(AUDIT_LOG_FILE, block.toString(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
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
