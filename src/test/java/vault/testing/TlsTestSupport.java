package vault.testing;

import vault.security.TlsSettings;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;

/**
 * Test-only wiring for the encrypted transport.
 *
 * <p>Every test that talks to a real server now does it the way the app does: over TLS, with the
 * server's certificate checked. Nothing here switches encryption off, because the app has no
 * unencrypted mode to switch to.
 */
public final class TlsTestSupport {

    private static final int CONNECT_TIMEOUT_MS = 5000;

    private TlsTestSupport() {
    }

    /** An encrypted listener on loopback, presenting the certificate this test run created. */
    public static SSLServerSocket loopbackServer() throws IOException {
        SSLContext context = TlsSettings.defaultSettings().serverContext();
        SSLServerSocket listener = (SSLServerSocket) context.getServerSocketFactory()
                .createServerSocket(0, 50, InetAddress.getLoopbackAddress());
        listener.setEnabledProtocols(TlsSettings.supportedProtocols());
        return listener;
    }

    /** A client socket that trusts this run's certificate, exactly like the app does. */
    public static Socket loopbackClient(int port) throws IOException {
        return TlsSettings.defaultSettings().openClientSocket("127.0.0.1", port, CONNECT_TIMEOUT_MS);
    }
}
