package vault.server;

import vault.core.NetConfig;
import vault.security.TlsConfigurationException;
import vault.security.TlsSettings;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * The vault server. It only ever listens on this computer's loopback address, and it only ever
 * accepts encrypted connections.
 *
 * <p>The certificate comes from {@link TlsSettings}: on the first start it is created for this
 * machine, and after that the same one is presented every time. If that certificate is missing and
 * cannot be created, or exists but cannot be read, the server refuses to start rather than listen
 * unencrypted.
 */
public class VaultServer {

    private static final int MAX_CONCURRENT_CLIENTS = 50;
    private static final int BACKLOG = 50;
    private static final int SOCKET_TIMEOUT_MS = 10000;

    private final int port;
    private final ExecutorService threadPool;
    private volatile boolean running = true;
    private ServerSocket serverSocket;

    public VaultServer() {
        this(NetConfig.resolvePort());
    }

    public VaultServer(int port) {
        if (port <= 0 || port > 65535) {
            throw new IllegalArgumentException("Port out of valid range: " + port);
        }
        this.port = port;
        this.threadPool = Executors.newFixedThreadPool(MAX_CONCURRENT_CLIENTS);
    }

    /**
     * Listens until {@link #shutdown()} is called.
     *
     * @throws TlsConfigurationException when the encrypted listener cannot be set up; nothing is
     *                                   opened in that case, so there is no unencrypted fallback
     */
    public void start() {
        try (SSLServerSocket boundSocket = openEncryptedListener()) {
            this.serverSocket = boundSocket;
            System.out.println("[Vault Server] Listening on 127.0.0.1:" + port + " (encrypted, TLS)");

            while (running && !boundSocket.isClosed()) {
                Socket clientSocket = boundSocket.accept();
                if (!running || threadPool.isShutdown()) {
                    closeQuietly(clientSocket);
                    break;
                }
                try {
                    clientSocket.setSoTimeout(SOCKET_TIMEOUT_MS);
                    threadPool.submit(new ClientHandler(clientSocket));
                } catch (RejectedExecutionException | IOException e) {
                    closeQuietly(clientSocket);
                    if (running) {
                        System.err.println("[Vault Server] Rejected or failed client socket: " + e.getMessage());
                    }
                }
            }
        } catch (IOException e) {
            if (running) {
                System.err.println("[Vault Server] Listener error: " + e.getMessage());
            }
        } finally {
            shutdown();
        }
    }

    /**
     * Builds the encrypted listener on the loopback address only.
     *
     * <p>Deliberately does this before anything else: the port is not opened unless the server has
     * a usable certificate.
     */
    private SSLServerSocket openEncryptedListener() {
        TlsSettings tls = TlsSettings.defaultSettings();
        SSLContext context = tls.serverContext();
        try {
            SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory()
                    .createServerSocket(port, BACKLOG, InetAddress.getLoopbackAddress());
            listener.setEnabledProtocols(TlsSettings.supportedProtocols());
            listener.setNeedClientAuth(false);
            return listener;
        } catch (IOException e) {
            throw new IllegalStateException(
                    "The vault server could not listen on port " + port + " of this computer: " + e.getMessage(), e);
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null && !socket.isClosed()) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Best-effort cleanup during shutdown or rejection
            }
        }
    }

    public void shutdown() {
        running = false;
        if (serverSocket != null && !serverSocket.isClosed()) {
            try {
                serverSocket.close();
            } catch (IOException e) {
                System.err.println("[Vault Server] Error closing server socket: " + e.getMessage());
            }
        }
        threadPool.shutdown();
        try {
            if (!threadPool.awaitTermination(5, TimeUnit.SECONDS)) {
                threadPool.shutdownNow();
            }
        } catch (InterruptedException e) {
            threadPool.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    public static void main(String[] args) {
        VaultServer server = new VaultServer();
        Runtime.getRuntime().addShutdownHook(new Thread(server::shutdown, "vault-server-shutdown"));
        try {
            server.start();
        } catch (TlsConfigurationException e) {
            System.err.println("[Vault Server] " + e.getMessage());
            System.exit(1);
        } catch (IllegalStateException e) {
            System.err.println("[Vault Server] " + e.getMessage());
            System.exit(1);
        }
    }
}
