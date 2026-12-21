package vault.security;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * The encrypted connection between the app and the vault server, and the files that make it work.
 *
 * <p>On the computer that runs the server, the first start makes a certificate for this machine and
 * keeps it in {@code ~/.vaultsecurity/tls}:
 * <ul>
 *   <li>{@code server-identity.p12} holds the server's private key and its certificate,</li>
 *   <li>{@code client-trust.p12} holds only the certificate, and is what the app trusts.</li>
 * </ul>
 * Both are ordinary PKCS#12 files, protected by the file system, not by a password somebody has to
 * type: the password below is fixed on purpose, because a password stored next to the file adds
 * nothing. Anyone who can read the folder can read the key, exactly like the rest of the vault's
 * local files.
 *
 * <p>What this gives: everything the app and the server say to each other is encrypted, so somebody
 * watching the network cannot read the login password, the wrapped private key or any vault entry.
 * What it does not give: proof that the server is the one you meant. A certificate nobody signed
 * proves nothing to a stranger; it only works because the app and the server are set up together on
 * one machine. Deployed on a real network, the certificate would have to come from a real authority.
 *
 * <p>There is no unencrypted path anywhere in the app: when these files are missing or unreadable
 * the connection fails with a plain message instead of falling back to plaintext.
 */
public final class TlsSettings {

    public static final String KEYSTORE_FILE_NAME = "server-identity.p12";
    public static final String TRUSTSTORE_FILE_NAME = "client-trust.p12";

    private static final String CERTIFICATE_ALIAS = "vault-server";
    private static final char[] STORE_PASSWORD = "cyber-vault-local".toCharArray();
    private static final String SERVER_CERTIFICATE_NAME = "Cyber Vault Local Server";
    private static final String KEYSTORE_TYPE = "PKCS12";
    private static final String[] SUPPORTED_PROTOCOLS = {"TLSv1.3", "TLSv1.2"};

    private static final String UNTRUSTED_MESSAGE =
            "This app does not trust the certificate the vault server sent, so the connection was "
                    + "stopped and nothing was sent. If the server's certificate was recreated, restart the app.";
    private static final String WRONG_NAME_MESSAGE =
            "The vault server answered with a certificate for a different computer name, so the "
                    + "connection was stopped and nothing was sent.";
    private static final String NO_TRUSTSTORE_MESSAGE =
            "This computer does not have the vault server's certificate yet, so the connection "
                    + "cannot be made securely. Start the vault server on this computer once, then try again.";
    private static final String HANDSHAKE_MESSAGE =
            "The encrypted connection to the vault server could not be set up, so nothing was sent. "
                    + "Check that the vault server is running and that its certificate files were not changed.";

    private final Path directory;

    private TlsSettings(Path directory) {
        this.directory = directory;
    }

    /** The settings the app and the server use: the folder next to the rest of the vault's data. */
    public static TlsSettings defaultSettings() {
        return new TlsSettings(defaultDirectory());
    }

    /** Settings that keep their certificate files in a folder of the caller's choosing. */
    public static TlsSettings in(Path directory) {
        if (directory == null) {
            throw new IllegalArgumentException("A folder for the certificate files is required");
        }
        return new TlsSettings(directory.toAbsolutePath().normalize());
    }

    public static Path defaultDirectory() {
        String userHome = System.getProperty("user.home");
        if (userHome == null || userHome.isBlank()) {
            return Paths.get(".vaultsecurity", "tls").toAbsolutePath().normalize();
        }
        return Paths.get(userHome, ".vaultsecurity", "tls").toAbsolutePath().normalize();
    }

    /** Protocols offered by both ends. Older, weaker ones are never negotiated. */
    public static String[] supportedProtocols() {
        return SUPPORTED_PROTOCOLS.clone();
    }

    public Path directory() {
        return directory;
    }

    public Path keystorePath() {
        return directory.resolve(KEYSTORE_FILE_NAME);
    }

    public Path truststorePath() {
        return directory.resolve(TRUSTSTORE_FILE_NAME);
    }

    /**
     * The server side. Creates the certificate for this computer the first time it is needed, then
     * always presents it.
     *
     * @throws TlsConfigurationException when the certificate cannot be created or read; the caller
     *                                   must stop instead of listening without encryption
     */
    public SSLContext serverContext() {
        Path keystore = keystorePath();
        Path truststore = truststorePath();
        createDirectory();

        if (!Files.exists(keystore)) {
            createIdentity(keystore, truststore);
        } else if (!Files.exists(truststore)) {
            rewriteTrustStore(keystore, truststore);
        }

        KeyStore store = loadKeyStore(keystore);
        try {
            KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            keyManagers.init(store, STORE_PASSWORD);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keyManagers.getKeyManagers(), null, null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new TlsConfigurationException(
                    "The vault server's certificate in " + keystore + " could not be used, so the server "
                            + "will not start. Delete that file and start the server again to create a new one.", e);
        }
    }

    /**
     * The client side. Trusts exactly the certificate the server wrote on this computer.
     *
     * @throws TlsConfigurationException when that file is missing or unreadable
     */
    public SSLContext clientContext() {
        Path truststore = truststorePath();
        if (!Files.exists(truststore)) {
            throw new TlsConfigurationException(NO_TRUSTSTORE_MESSAGE);
        }
        KeyStore store = loadTrustStore(truststore);
        try {
            TrustManagerFactory trustManagers =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trustManagers.init(store);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustManagers.getTrustManagers(), null);
            return context;
        } catch (GeneralSecurityException e) {
            throw new TlsConfigurationException(
                    "The vault server's certificate file (" + truststore + ") could not be used, so the "
                            + "connection cannot be made securely.", e);
        }
    }

    /**
     * Opens an encrypted connection and proves the other end is the server this app trusts.
     *
     * <p>The certificate is checked against the truststore and the name in it is checked against the
     * host that was asked for. Anything else closes the connection: no reply is read and nothing is
     * sent on an unverified connection.
     *
     * @throws IOException              when the server cannot be reached at all
     * @throws TlsConfigurationException when the encrypted connection or the identity check fails
     */
    public Socket openClientSocket(String host, int port, int connectTimeoutMs) throws IOException {
        SSLContext context = clientContext();
        InetAddress[] addresses = InetAddress.getAllByName(host);
        IOException lastFailure = null;

        for (InetAddress address : addresses) {
            SSLSocket socket = null;
            try {
                socket = (SSLSocket) context.getSocketFactory().createSocket();
                socket.setSoTimeout(connectTimeoutMs);
                socket.setEnabledProtocols(SUPPORTED_PROTOCOLS);

                SSLParameters parameters = socket.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                socket.setSSLParameters(parameters);

                socket.connect(new InetSocketAddress(address, port), connectTimeoutMs);
                socket.startHandshake();
                verifyPeerHost(host, peerCertificate(socket));
                return socket;
            } catch (SSLHandshakeException e) {
                // A certificate this app will not accept is final: another address would not fix it.
                closeQuietly(socket);
                throw new TlsConfigurationException(describeHandshakeFailure(e), e);
            } catch (SSLException e) {
                closeQuietly(socket);
                throw new TlsConfigurationException(HANDSHAKE_MESSAGE, e);
            } catch (IOException e) {
                // This address did not answer; a name like localhost can resolve to more than one.
                closeQuietly(socket);
                lastFailure = e;
            }
        }

        if (lastFailure != null) {
            throw lastFailure;
        }
        throw new IOException("No address found for " + host);
    }

    /** The certificate the other end presented, already checked against the truststore by the handshake. */
    public static X509Certificate peerCertificate(Socket socket) {
        if (!(socket instanceof SSLSocket sslSocket)) {
            throw new TlsConfigurationException(HANDSHAKE_MESSAGE);
        }
        try {
            Certificate[] chain = sslSocket.getSession().getPeerCertificates();
            if (chain == null || chain.length == 0 || !(chain[0] instanceof X509Certificate certificate)) {
                throw new TlsConfigurationException(HANDSHAKE_MESSAGE);
            }
            return certificate;
        } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
            throw new TlsConfigurationException(HANDSHAKE_MESSAGE, e);
        }
    }

    /**
     * Checks that the certificate really names the computer that was asked for.
     *
     * <p>The handshake already does this; this second check makes the rule explicit and gives a
     * message a person can act on.
     */
    public static void verifyPeerHost(String host, X509Certificate certificate) {
        String requested = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        if (requested.isEmpty()) {
            throw new TlsConfigurationException(WRONG_NAME_MESSAGE);
        }
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            throw new TlsConfigurationException(WRONG_NAME_MESSAGE, e);
        }
        if (names != null) {
            for (List<?> entry : names) {
                if (entry == null || entry.size() < 2) {
                    continue;
                }
                Object type = entry.get(0);
                Object value = entry.get(1);
                if (!(type instanceof Integer kind) || value == null) {
                    continue;
                }
                if (kind == 2 && requested.equalsIgnoreCase(String.valueOf(value))) {
                    return;
                }
                if (kind == 7 && sameAddress(requested, String.valueOf(value))) {
                    return;
                }
            }
        }
        throw new TlsConfigurationException(WRONG_NAME_MESSAGE);
    }

    // ------------------------------------------------------------- certificate files

    private void createDirectory() {
        try {
            Files.createDirectories(directory);
            FileAccess.lockDown(directory);
        } catch (IOException e) {
            throw new TlsConfigurationException(
                    "The vault server could not create its certificate folder at " + directory
                            + ". Check that the folder can be written to.", e);
        }
    }

    private void createIdentity(Path keystore, Path truststore) {
        LocalCertificate identity = LocalCertificate.generate(
                SERVER_CERTIFICATE_NAME, List.of("localhost"), List.of("127.0.0.1", "::1"));
        writeIdentityFiles(this, identity);
        System.out.println("[Vault Server] Created a new certificate for this computer: " + keystore);
        System.out.println("[Vault Server] The app will trust it through: " + truststore);
    }

    /**
     * Writes a certificate this server should present, plus the matching file the app trusts.
     *
     * <p>Used to create the first-run identity, and it is the place to put a certificate from a real
     * authority if this ever runs anywhere other than one computer.
     *
     * @return settings that use the files just written
     */
    public static TlsSettings writeIdentityFiles(Path directory, LocalCertificate identity) {
        if (identity == null) {
            throw new IllegalArgumentException("A certificate is required");
        }
        TlsSettings settings = in(directory);
        settings.createDirectory();
        writeIdentityFiles(settings, identity);
        return settings;
    }

    private static void writeIdentityFiles(TlsSettings settings, LocalCertificate identity) {
        Path keystore = settings.keystorePath();
        Path truststore = settings.truststorePath();
        try {
            KeyStore store = KeyStore.getInstance(KEYSTORE_TYPE);
            store.load(null, null);
            store.setKeyEntry(CERTIFICATE_ALIAS, identity.getPrivateKey(), STORE_PASSWORD,
                    new Certificate[]{identity.getCertificate()});
            settings.writeStore(store, keystore);
            settings.writeTrustStore(truststore, identity.getCertificate());
            restrictToOwner(keystore);
            restrictToOwner(truststore);
        } catch (IOException | GeneralSecurityException e) {
            throw new TlsConfigurationException(
                    "The vault server could not write its certificate files in " + settings.directory()
                            + ". Check that the folder can be written to.", e);
        }
    }

    private void rewriteTrustStore(Path keystore, Path truststore) {
        KeyStore store = loadKeyStore(keystore);
        try {
            Certificate certificate = store.getCertificate(CERTIFICATE_ALIAS);
            if (!(certificate instanceof X509Certificate x509Certificate)) {
                throw new TlsConfigurationException(
                        "The vault server's certificate file (" + keystore + ") does not contain a certificate, "
                                + "so the server will not start. Delete that file and start the server again.");
            }
            writeTrustStore(truststore, x509Certificate);
            restrictToOwner(truststore);
        } catch (IOException | GeneralSecurityException e) {
            throw new TlsConfigurationException(
                    "The vault server could not write the certificate the app needs at " + truststore
                            + ". Check that the folder can be written to.", e);
        }
    }

    private KeyStore loadKeyStore(Path keystore) {
        try (InputStream in = Files.newInputStream(keystore)) {
            KeyStore store = KeyStore.getInstance(KEYSTORE_TYPE);
            store.load(in, STORE_PASSWORD);
            if (!store.isKeyEntry(CERTIFICATE_ALIAS)) {
                throw new TlsConfigurationException(
                        "The vault server's certificate file (" + keystore + ") does not hold a server key, "
                                + "so the server will not start. Delete that file and start the server again "
                                + "to create a new one.");
            }
            return store;
        } catch (IOException | GeneralSecurityException e) {
            throw new TlsConfigurationException(
                    "The vault server's certificate file (" + keystore + ") could not be read, so the server "
                            + "will not start and will not listen without encryption. Delete that file and start "
                            + "the server again to create a new one.", e);
        }
    }

    private KeyStore loadTrustStore(Path truststore) {
        try (InputStream in = Files.newInputStream(truststore)) {
            KeyStore store = KeyStore.getInstance(KEYSTORE_TYPE);
            store.load(in, STORE_PASSWORD);
            return store;
        } catch (IOException | GeneralSecurityException e) {
            throw new TlsConfigurationException(
                    "The vault server's certificate file (" + truststore + ") could not be read, so the "
                            + "connection cannot be made securely. Start the vault server again to recreate it.", e);
        }
    }

    private void writeTrustStore(Path truststore, X509Certificate certificate)
            throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(KEYSTORE_TYPE);
        store.load(null, null);
        store.setCertificateEntry(CERTIFICATE_ALIAS, certificate);
        writeStore(store, truststore);
    }

    /** Writes the store next to its final name and moves it into place, so a reader never sees half a file. */
    private void writeStore(KeyStore store, Path target) throws GeneralSecurityException, IOException {
        Path temporary = target.resolveSibling(target.getFileName().toString() + ".tmp");
        try (OutputStream out = Files.newOutputStream(temporary)) {
            store.store(out, STORE_PASSWORD);
        }
        try {
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /** Keeps the key files to the account that runs the server, on Windows and everywhere else. */
    private static void restrictToOwner(Path path) {
        FileAccess.lockDown(path);
    }

    // ------------------------------------------------------------- failure messages

    /**
     * Tells the two failures a person can actually fix apart: a certificate this app does not
     * trust, and a trusted certificate that was issued for a different computer name.
     *
     * <p>The type of the underlying error decides, not the wording of a message: a failed path
     * check always carries a {@link CertPathValidatorException}, an identity check only carries a
     * plain {@link java.security.cert.CertificateException}.
     */
    private static String describeHandshakeFailure(SSLHandshakeException failure) {
        boolean pathFailure = false;
        boolean identityFailure = false;
        Throwable current = failure;
        for (int depth = 0; current != null && depth < 10; depth++) {
            if (current instanceof CertPathValidatorException) {
                pathFailure = true;
            } else if (current instanceof java.security.cert.CertificateException) {
                identityFailure = true;
            }
            current = current.getCause();
        }
        if (pathFailure) {
            return UNTRUSTED_MESSAGE;
        }
        if (identityFailure) {
            return WRONG_NAME_MESSAGE;
        }
        String text = messagesOf(failure);
        if (text.contains("pkix") || text.contains("certification path") || text.contains("signature check failed")) {
            return UNTRUSTED_MESSAGE;
        }
        if (text.contains("no subject alternative") || text.contains("no name matching")) {
            return WRONG_NAME_MESSAGE;
        }
        return HANDSHAKE_MESSAGE;
    }

    private static String messagesOf(Throwable failure) {
        StringBuilder text = new StringBuilder();
        Throwable current = failure;
        int depth = 0;
        while (current != null && depth < 10) {
            if (current.getMessage() != null) {
                text.append(current.getMessage()).append(' ');
            }
            current = current.getCause();
            depth++;
        }
        return text.toString().toLowerCase(Locale.ROOT);
    }

    private static boolean sameAddress(String requested, String certificateValue) {
        if (requested.equalsIgnoreCase(certificateValue)) {
            return true;
        }
        try {
            InetAddress asked = InetAddress.getByName(requested);
            InetAddress named = InetAddress.getByName(certificateValue);
            return java.util.Arrays.equals(asked.getAddress(), named.getAddress());
        } catch (IOException e) {
            return false;
        }
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Nothing useful to do while a connection is being thrown away.
            }
        }
    }
}
