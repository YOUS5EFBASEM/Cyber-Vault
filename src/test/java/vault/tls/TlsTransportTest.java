package vault.tls;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import vault.client.ApiClient;
import vault.client.ApiClient.ApiException;
import vault.client.CompanyVaultClient;
import vault.client.KeyMaterialBootstrap;
import vault.security.AccountKeyManager;
import vault.security.AESCipher;
import vault.security.CipherMechanism;
import vault.security.LocalCertificate;
import vault.security.TlsConfigurationException;
import vault.security.TlsSettings;
import vault.server.ClientHandler;
import vault.server.VaultServer;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The encrypted transport, end to end.
 *
 * <p>Everything here goes through the real {@link VaultServer} and the real {@link ApiClient}: no
 * test switches encryption off, because the app has no way to run without it. Each test starts from
 * an empty data folder and an empty certificate folder in a throwaway home directory.
 */
class TlsTransportTest {

    private static final String ADMIN_PASSWORD = "adminpass123";
    private static final String ALICE_PASSWORD = "alicepass123";
    private static final String WEBSITE = "portal.example";
    private static final String USERNAME = "portal-user";
    private static final String PASSWORD = "S3cret-portal";
    private static final String ELSEWHERE = "vault-elsewhere.example";

    private static final CipherMechanism CIPHER = new AESCipher();

    private static final Path TEMP_HOME;
    private static final Path DATA_DIR;
    private static final Path TLS_DIR;

    static {
        try {
            TEMP_HOME = Files.createTempDirectory("vault-tls-test-home");
        } catch (IOException e) {
            throw new IllegalStateException("Could not create a temporary home directory for tests", e);
        }
        System.setProperty("user.home", TEMP_HOME.toAbsolutePath().toString());
        DATA_DIR = ClientHandler.getDataDirectory();
        TLS_DIR = TlsSettings.defaultDirectory();
    }

    private final List<VaultServer> runningServers = new ArrayList<>();
    private final List<RecordingListener> foreignListeners = new ArrayList<>();

    @BeforeEach
    void resetFolders() throws IOException {
        deleteRecursively(DATA_DIR);
        deleteRecursively(TLS_DIR);
        Files.createDirectories(DATA_DIR);
    }

    @AfterEach
    void stopEverything() {
        for (VaultServer server : runningServers) {
            server.shutdown();
        }
        runningServers.clear();
        for (RecordingListener listener : foreignListeners) {
            listener.close();
        }
        foreignListeners.clear();
    }

    // ---------------------------------------------------------------- the normal path

    @Test
    void theAppMakesItsOwnCertificateOnFirstStartAndTheClientLogsInOverIt() throws Exception {
        int port = startVaultServer();

        assertTrue(Files.exists(TlsSettings.defaultSettings().keystorePath()),
                "the first start must create the server's certificate");
        assertTrue(Files.exists(TlsSettings.defaultSettings().truststorePath()),
                "the first start must create the file the app trusts");

        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "first account creation failed: " + reply);
            String adminId = reply.substring("SUCCESS,".length());

            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            assertTrue(api.isAuthenticated());
            assertTrue(api.request("GET_MY_KEY").startsWith("NO_KEY"),
                    "a signed-in client must be able to work over the encrypted connection");
        }
    }

    @Test
    void theConnectionIsTls() throws Exception {
        int port = startVaultServer();

        try (Socket socket = TlsSettings.defaultSettings().openClientSocket("127.0.0.1", port, 5000)) {
            SSLSocket encrypted = (SSLSocket) socket;
            assertTrue(encrypted.getSession().getProtocol().startsWith("TLSv1."),
                    "expected a TLS session, saw " + encrypted.getSession().getProtocol());
            assertNotNull(encrypted.getSession().getCipherSuite());
            assertNotNull(TlsSettings.peerCertificate(socket),
                    "the server must present a certificate the client has already checked");
        }
    }

    @Test
    void theDefaultHostNameConnects() throws Exception {
        int port = startVaultServer();

        // The app connects to "localhost" out of the box; that name can resolve to more than one
        // address, and only one of them is the loopback the server listens on.
        try (ApiClient api = new ApiClient("localhost", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "sign-in over the default host failed: " + reply);
        }
    }

    @Test
    void theServerOnlyListensOnThisComputer() throws Exception {
        int port = startVaultServer();
        List<InetAddress> otherAddresses = nonLoopbackAddresses();
        assumeTrue(!otherAddresses.isEmpty(), "this machine has no second network address to try");

        for (InetAddress address : otherAddresses) {
            assertThrows(IOException.class, () -> {
                try (Socket plain = new Socket()) {
                    plain.connect(new InetSocketAddress(address, port), 700);
                }
            }, "the vault server must not answer on " + address.getHostAddress());
        }
    }

    // ---------------------------------------------------------------- refusals

    @Test
    void anUntrustedCertificateIsRejectedBeforeAnythingIsSent() throws Exception {
        // The app already has the certificate of its own server; this other one is a stranger.
        startVaultServer();
        Path foreignHome = Files.createTempDirectory("vault-foreign-identity");
        RecordingListener foreign = recordWith(TlsSettings.in(foreignHome));

        try (ApiClient api = new ApiClient("127.0.0.1", foreign.port())) {
            ApiException failure = assertThrows(ApiException.class,
                    () -> api.login("ADMIN", ADMIN_PASSWORD));
            assertTrue(failure.getMessage().contains("does not trust"),
                    "expected a plain message about trust, got: " + failure.getMessage());
        }
        Thread.sleep(200);
        assertEquals(List.of(), foreign.receivedLines(),
                "nothing may be sent to a server this app does not trust");
    }

    @Test
    void aCertificateForAnotherComputerNameIsRejected() throws Exception {
        Path elsewhereHome = Files.createTempDirectory("vault-elsewhere-identity");
        TlsSettings elsewhere = TlsSettings.writeIdentityFiles(elsewhereHome,
                LocalCertificate.generate("Vault Elsewhere", List.of(ELSEWHERE), List.of()));
        RecordingListener foreign = recordWith(elsewhere);

        try (ApiClient api = new ApiClient("127.0.0.1", foreign.port(), elsewhere)) {
            ApiException failure = assertThrows(ApiException.class,
                    () -> api.login("ADMIN", ADMIN_PASSWORD));
            assertTrue(failure.getMessage().contains("different computer name"),
                    "expected a plain message about the name, got: " + failure.getMessage());
        }
        Thread.sleep(200);
        assertEquals(List.of(), foreign.receivedLines(),
                "nothing may be sent to a server that cannot prove which computer it is");
    }

    @Test
    void aBrokenCertificateFileStopsTheServerInsteadOfListeningInPlaintext() throws Exception {
        Path keystore = TlsSettings.defaultSettings().keystorePath();
        Files.createDirectories(keystore.getParent());
        Files.writeString(keystore, "this is not a keystore", StandardCharsets.UTF_8);

        int port = freePort();
        VaultServer server = new VaultServer(port);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread thread = new Thread(() -> {
            try {
                server.start();
            } catch (Throwable thrown) {
                failure.set(thrown);
            }
        }, "vault-tls-test-broken-server");
        thread.setDaemon(true);
        thread.start();
        thread.join(5000);
        server.shutdown();

        assertNotNull(failure.get(), "the server must refuse to start without a usable certificate");
        assertTrue(failure.get() instanceof TlsConfigurationException,
                "expected a clear configuration failure, got: " + failure.get());
        assertTrue(failure.get().getMessage().contains("will not start"), failure.get().getMessage());
        assertFalse(waitUntilListening(port, 800),
                "the server must not listen at all when it cannot set up encryption");
        assertThrows(IOException.class, () -> {
            try (Socket plain = new Socket()) {
                plain.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 500);
            }
        }, "a plaintext client must find nothing to talk to");
    }

    @Test
    void aClientWithoutTheServerCertificateRefusesToConnect() throws Exception {
        int port = startVaultServer();
        Files.delete(TlsSettings.defaultSettings().truststorePath());

        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            ApiException failure = assertThrows(ApiException.class,
                    () -> api.login("ADMIN", ADMIN_PASSWORD));
            assertTrue(failure.getMessage().contains("does not have the vault server's certificate"),
                    "expected a plain message about the missing certificate, got: " + failure.getMessage());
        }
    }

    @Test
    void aPlaintextClientCannotUseTheServer() throws Exception {
        int port = startVaultServer();

        try (Socket plain = new Socket()) {
            plain.setSoTimeout(5000);
            plain.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 2000);
            PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(plain.getOutputStream(), StandardCharsets.UTF_8), true);
            out.println("LOGIN,ADMIN," + ADMIN_PASSWORD);
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(plain.getInputStream(), StandardCharsets.UTF_8));
            String reply = in.readLine();
            assertTrue(reply == null || !reply.startsWith("SUCCESS"),
                    "an unencrypted client must never get a login answer, got: " + reply);
        }

        // The server is unharmed: the encrypted path still works after the plaintext attempt.
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "the server must still work: " + reply);
        }
    }

    // ---------------------------------------------------------------- the whole flow

    @Test
    void theSharedVaultStillWorksEndToEndOverTls() throws Exception {
        int port = startVaultServer();

        String adminId;
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            String reply = api.request("REGISTER," + ADMIN_PASSWORD + ",System Admin");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "first account creation failed: " + reply);
            adminId = reply.substring("SUCCESS,".length());
        }
        String aliceId = registerEmployee(port, adminId);

        try (Session admin = new Session(port, adminId, ADMIN_PASSWORD);
             Session alice = new Session(port, aliceId, ALICE_PASSWORD)) {

            CompanyVaultClient.Result saved = CompanyVaultClient.save(
                    admin.api, adminId, null, admin.keys, CIPHER, WEBSITE, USERNAME, PASSWORD);
            assertTrue(saved.isOk(), saved.getMessage());

            CompanyVaultClient.Result shared = CompanyVaultClient.grant(
                    admin.api, adminId, null, admin.keys, aliceId, WEBSITE);
            assertTrue(shared.isOk(), shared.getMessage());

            CompanyVaultClient.Result opened = CompanyVaultClient.open(
                    alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE);
            assertTrue(opened.isOk(), opened.getMessage());
            assertNotNull(opened.getEntry());
            assertEquals(USERNAME, opened.getEntry().getUsername());
            assertEquals(PASSWORD, opened.getEntry().getPassword());

            assertEquals("SUCCESS,Access revoked.",
                    admin.api.request("REVOKE," + aliceId + "," + WEBSITE));
            CompanyVaultClient.Result afterRevoke = CompanyVaultClient.open(
                    alice.api, aliceId, null, alice.keys, CIPHER, WEBSITE);
            assertFalse(afterRevoke.isOk(), "a revoked employee must not open the entry again");
        }
    }

    // ---------------------------------------------------------------- helpers

    private int startVaultServer() throws Exception {
        int port = freePort();
        VaultServer server = new VaultServer(port);
        Thread thread = new Thread(server::start, "vault-tls-test-server");
        thread.setDaemon(true);
        thread.start();
        runningServers.add(server);
        assertTrue(waitUntilListening(port, 5000), "the vault server never started listening");
        return port;
    }

    private String registerEmployee(int port, String adminId) throws Exception {
        try (ApiClient api = new ApiClient("127.0.0.1", port)) {
            assertEquals("ADMIN", api.login(adminId, ADMIN_PASSWORD));
            String reply = api.request("REGISTER," + ALICE_PASSWORD + ",Alice Employee");
            assertTrue(reply.startsWith("SUCCESS,EMP-"), "employee creation failed: " + reply);
            return reply.substring("SUCCESS,".length());
        }
    }

    private RecordingListener recordWith(TlsSettings settings) throws IOException {
        RecordingListener listener = new RecordingListener(settings);
        foreignListeners.add(listener);
        return listener;
    }

    private static List<InetAddress> nonLoopbackAddresses() throws IOException {
        List<InetAddress> addresses = new ArrayList<>();
        for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
            if (!networkInterface.isUp()) {
                continue;
            }
            for (InetAddress address : Collections.list(networkInterface.getInetAddresses())) {
                if (!address.isLoopbackAddress() && address instanceof java.net.Inet4Address) {
                    addresses.add(address);
                }
            }
        }
        return addresses;
    }

    private static int freePort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return probe.getLocalPort();
        }
    }

    private static boolean waitUntilListening(int port, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try (Socket probe = new Socket()) {
                probe.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 200);
                return true;
            } catch (IOException notYet) {
                try {
                    Thread.sleep(25);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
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

    /** A signed-in client with its account key material, the way the screens hold them. */
    private static final class Session implements AutoCloseable {
        private final ApiClient api;
        private final AccountKeyManager keys;

        private Session(int port, String userId, String password) throws Exception {
            api = new ApiClient("127.0.0.1", port);
            api.login(userId, password);
            keys = KeyMaterialBootstrap.prepare(api, password);
        }

        @Override
        public void close() {
            api.close();
        }
    }

    /**
     * A server that presents some other certificate and writes down every line it is sent, so a
     * test can prove that a refused client sent nothing at all.
     */
    private static final class RecordingListener implements AutoCloseable {

        private final SSLServerSocket listener;
        private final List<String> receivedLines = Collections.synchronizedList(new ArrayList<>());

        private RecordingListener(TlsSettings settings) throws IOException {
            SSLContext context = settings.serverContext();
            listener = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(0, 20, InetAddress.getLoopbackAddress());
            listener.setEnabledProtocols(TlsSettings.supportedProtocols());
            Thread acceptor = new Thread(this::acceptLoop, "vault-tls-test-foreign-acceptor");
            acceptor.setDaemon(true);
            acceptor.start();
        }

        private int port() {
            return listener.getLocalPort();
        }

        private List<String> receivedLines() {
            return new ArrayList<>(receivedLines);
        }

        private void acceptLoop() {
            while (!listener.isClosed()) {
                try {
                    Socket accepted = listener.accept();
                    Thread worker = new Thread(() -> record(accepted), "vault-tls-test-foreign-worker");
                    worker.setDaemon(true);
                    worker.start();
                } catch (IOException stopped) {
                    return;
                }
            }
        }

        private void record(Socket accepted) {
            try (Socket socket = accepted;
                 BufferedReader in = new BufferedReader(
                         new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = in.readLine()) != null) {
                    receivedLines.add(line);
                }
            } catch (IOException handshakeRefused) {
                // A client that does not trust this certificate stops before sending anything.
            }
        }

        @Override
        public void close() {
            try {
                listener.close();
            } catch (IOException ignored) {
                // Closing a test listener; nothing to recover.
            }
        }
    }
}
