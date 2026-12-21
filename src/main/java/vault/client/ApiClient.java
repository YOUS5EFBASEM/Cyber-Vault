package vault.client;

import vault.core.NetConfig;
import vault.core.ReplyFraming;
import vault.security.TlsConfigurationException;
import vault.security.TlsSettings;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

public class ApiClient implements AutoCloseable {

    private static final int CONNECT_TIMEOUT_MS = 5000;
    private static final int READ_TIMEOUT_MS = 10000;
    private static final int MAX_LINE_LENGTH = 8192;

    private final String host;
    private final int port;
    private final TlsSettings tls;
    private final Object ioLock = new Object();

    private Socket socket;
    private BufferedReader in;
    private PrintWriter out;

    private String authenticatedUserId;
    private String authenticatedRole;
    private String cachedPassword;
    private boolean closed;

    public ApiClient() {
        this(NetConfig.resolveHost(), NetConfig.resolvePort());
    }

    public ApiClient(String host, int port) {
        this(host, port, TlsSettings.defaultSettings());
    }

    /**
     * @param tls where the certificate this client trusts is kept; every connection is encrypted and
     *            the server's identity is checked before a single byte of the request is sent
     */
    public ApiClient(String host, int port, TlsSettings tls) {
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Host must not be null or blank");
        }
        if (port <= 0 || port > 65535) {
            throw new IllegalArgumentException("Port out of valid range: " + port);
        }
        if (tls == null) {
            throw new IllegalArgumentException("TLS settings must not be null");
        }
        this.host = host.trim();
        this.port = port;
        this.tls = tls;
    }

    public String getAuthenticatedUserId() {
        synchronized (ioLock) {
            return authenticatedUserId;
        }
    }

    public String getAuthenticatedRole() {
        synchronized (ioLock) {
            return authenticatedRole;
        }
    }

    public boolean isAuthenticated() {
        synchronized (ioLock) {
            return authenticatedUserId != null && authenticatedRole != null && !closed;
        }
    }

    public void setCurrentPassword(String newPassword) {
        synchronized (ioLock) {
            this.cachedPassword = newPassword;
        }
    }

    public String login(String userId, String password) throws ApiException {
        Objects.requireNonNull(userId, "userId must not be null");
        Objects.requireNonNull(password, "password must not be null");

        String normalizedId = userId.trim().toUpperCase();
        if (normalizedId.isEmpty() || password.isEmpty()) {
            throw new ApiException("Please enter both your ID and password.");
        }
        if (hasDisallowedControlOrDelimiter(normalizedId) || hasNewlineOrComma(password)) {
            throw new ApiException("Your ID or password contains unsupported characters.");
        }

        synchronized (ioLock) {
            ensureOpenNotClosed();
            clearSessionLocked();
            openSocketLocked();

            String response;
            try {
                response = sendAndReadLineLocked("LOGIN," + normalizedId + "," + password);
            } catch (TransportException e) {
                logTechnicalDetail("Login transport error: " + e.getMessage());
                closeSocketLocked();
                throw new ApiException("Unable to complete sign-in due to a connection error.");
            }

            if (response == null) {
                closeSocketLocked();
                throw new ApiException("Could not complete sign-in because the server closed the connection.");
            }
            if (response.startsWith("DENIED,SYSTEM_FROZEN")) {
                throw new ApiException("The vault is currently frozen by an administrator.");
            }
            if (response.startsWith("DENIED,TOO_MANY_ATTEMPTS")) {
                throw new ApiException("Too many failed attempts on this ID. Wait a few minutes, then try again.");
            }
            if (response.startsWith("DENIED,ACCOUNT_LOCKED")) {
                throw new ApiException("This account is locked. Contact your administrator to unlock it.");
            }
            if (response.startsWith("DENIED,ACCOUNT_PENDING")) {
                throw new ApiException("This account is waiting for an administrator to activate it. "
                        + "Ask your administrator to approve it, then sign in again.");
            }
            if (!response.startsWith("SUCCESS,")) {
                throw new ApiException("Invalid ID or password.");
            }

            String[] parts = response.split(",", -1);
            if (parts.length < 2 || parts[1].isBlank()) {
                logTechnicalDetail("Malformed SUCCESS login response: " + response);
                throw new ApiException("Received an unexpected sign-in reply from the server.");
            }

            this.authenticatedUserId = normalizedId;
            this.authenticatedRole = parts[1].trim().toUpperCase();
            this.cachedPassword = password;
            return this.authenticatedRole;
        }
    }

    public String request(String command) throws ApiException {
        Objects.requireNonNull(command, "command must not be null");
        String trimmed = command.trim();
        if (trimmed.isEmpty()) {
            throw new ApiException("Cannot send an empty request.");
        }
        if (trimmed.indexOf('\n') >= 0 || trimmed.indexOf('\r') >= 0) {
            throw new ApiException("Request contains invalid line breaks.");
        }

        String upperCmd = trimmed.split(",", -1)[0].trim().toUpperCase();
        boolean preAuthCommand = "REGISTER".equals(upperCmd) || "LOGIN".equals(upperCmd);

        synchronized (ioLock) {
            ensureOpenNotClosed();
            if (!preAuthCommand && (authenticatedUserId == null || authenticatedRole == null)) {
                throw new ApiException("Please sign in before performing this action.");
            }

            if (socket == null || socket.isClosed() || !socket.isConnected() || in == null || out == null) {
                openSocketLocked();
                if (!preAuthCommand) {
                    reauthenticateLocked();
                }
            }

            try {
                String response = sendAndReadLineLocked(trimmed);
                if (response != null) {
                    return sanitizeResponseForCaller(response);
                }
                logTechnicalDetail("Server returned EOF on first attempt for command: " + upperCmd);
            } catch (TransportException transportFailure) {
                logTechnicalDetail("First request attempt transport failure (" + upperCmd + "): "
                        + transportFailure.getMessage());
            }

            // Retry only after an actual transport failure or unexpected EOF, never after a protocol reply.
            closeSocketLocked();
            openSocketLocked();
            if (!preAuthCommand) {
                reauthenticateLocked();
            }

            String retryResponse;
            try {
                retryResponse = sendAndReadLineLocked(trimmed);
            } catch (TransportException retryFailure) {
                logTechnicalDetail("Retry request transport failure (" + upperCmd + "): "
                        + retryFailure.getMessage());
                closeSocketLocked();
                throw new ApiException("Lost connection to the server while processing your request.");
            }

            if (retryResponse == null) {
                closeSocketLocked();
                throw new ApiException("Lost connection to the server while processing your request.");
            }
            return sanitizeResponseForCaller(retryResponse);
        }
    }

    @Override
    public void close() {
        synchronized (ioLock) {
            closed = true;
            clearSessionLocked();
            closeSocketLocked();
        }
    }

    private void ensureOpenNotClosed() throws ApiException {
        if (closed) {
            throw new ApiException("This client session has already been closed.");
        }
    }

    private void clearSessionLocked() {
        this.authenticatedUserId = null;
        this.authenticatedRole = null;
        this.cachedPassword = null;
    }

    /**
     * Opens an encrypted connection and checks the server's certificate before anything is sent.
     *
     * <p>There is no unencrypted path: if the encrypted connection or the identity check fails, the
     * call fails with a plain message and no request is written.
     */
    private void openSocketLocked() throws ApiException {
        closeSocketLocked();
        Socket created = null;
        try {
            created = tls.openClientSocket(host, port, CONNECT_TIMEOUT_MS);
            created.setSoTimeout(READ_TIMEOUT_MS);
            this.socket = created;
            this.in = new BufferedReader(
                    new InputStreamReader(created.getInputStream(), StandardCharsets.UTF_8)
            );
            this.out = new PrintWriter(
                    new OutputStreamWriter(created.getOutputStream(), StandardCharsets.UTF_8),
                    true
            );
        } catch (TlsConfigurationException e) {
            closeQuietly(created);
            logTechnicalDetail("Encrypted connection refused for " + host + ":" + port + " -> " + e.getMessage());
            throw new ApiException(e.getMessage());
        } catch (IOException e) {
            closeQuietly(created);
            logTechnicalDetail("Socket connection failed to " + host + ":" + port + " -> " + e.getMessage());
            throw new ApiException("The vault server is not running. Start it on this computer, then sign in again.");
        }
    }

    private void closeQuietly(Socket target) {
        if (target == null) {
            return;
        }
        try {
            target.close();
        } catch (IOException e) {
            logTechnicalDetail("Failed closing socket after a failed connection: " + e.getMessage());
        }
    }

    private void reauthenticateLocked() throws ApiException {
        if (authenticatedUserId == null || cachedPassword == null) {
            throw new ApiException("Your session expired. Please sign in again.");
        }
        String authResponse;
        try {
            authResponse = sendAndReadLineLocked("LOGIN," + authenticatedUserId + "," + cachedPassword);
        } catch (TransportException e) {
            clearSessionLocked();
            closeSocketLocked();
            logTechnicalDetail("Re-authentication transport failure: " + e.getMessage());
            throw new ApiException("Your session could not be restored. Please sign in again.");
        }
        if (authResponse == null || !authResponse.startsWith("SUCCESS,")) {
            clearSessionLocked();
            closeSocketLocked();
            throw new ApiException("Your session could not be restored. Please sign in again.");
        }
        String[] parts = authResponse.split(",", -1);
        if (parts.length >= 2 && !parts[1].isBlank()) {
            this.authenticatedRole = parts[1].trim().toUpperCase();
        }
    }

    private String sendAndReadLineLocked(String payload) throws TransportException, ApiException {
        if (out == null || in == null || socket == null || socket.isClosed()) {
            throw new TransportException("Connection to the vault server is not open.");
        }
        try {
            out.println(payload);
            if (out.checkError()) {
                throw new TransportException("Failed to write request line to socket.");
            }
            return readCompleteReplyLocked(in.readLine());
        } catch (IOException e) {
            throw new TransportException("I/O error during request/response: " + e.getMessage(), e);
        }
    }

    /**
     * Reads one whole reply. A short reply is one line. A long reply arrives as an announced number
     * of lines that are joined back in order, which is what lets a big vault or a long audit log
     * through without weakening the limit on any single line.
     */
    private String readCompleteReplyLocked(String firstLine) throws TransportException, ApiException {
        if (firstLine == null) {
            return null;
        }
        int chunks = ReplyFraming.parseHeader(firstLine);
        if (chunks < 0) {
            if (firstLine.length() > MAX_LINE_LENGTH) {
                logTechnicalDetail("Server response exceeded maximum length: " + firstLine.length());
                throw new ApiException("Received an oversized response from the server.");
            }
            return firstLine;
        }
        StringBuilder reply = new StringBuilder(
                Math.min(chunks * ReplyFraming.CHUNK_CHARS, ReplyFraming.MAX_REPLY_CHARS));
        for (int i = 0; i < chunks; i++) {
            String chunk;
            try {
                chunk = in.readLine();
            } catch (IOException e) {
                throw new TransportException("I/O error while reading a long reply: " + e.getMessage(), e);
            }
            if (chunk == null) {
                throw new TransportException("The server stopped sending a long reply.");
            }
            if (chunk.length() > MAX_LINE_LENGTH) {
                logTechnicalDetail("Server reply line exceeded maximum length: " + chunk.length());
                throw new ApiException("Received an oversized response from the server.");
            }
            reply.append(chunk);
            if (reply.length() > ReplyFraming.MAX_REPLY_CHARS) {
                logTechnicalDetail("Server reply exceeded the overall limit: " + reply.length());
                throw new ApiException("The server's reply was too large to display.");
            }
        }
        return reply.toString();
    }

    private String sanitizeResponseForCaller(String response) throws ApiException {
        if (response.equals("FAILED,PASSWORD_TOO_SHORT")) {
            logTechnicalDetail("Server rejected short password: " + response);
            throw new ApiException("Your password must be at least 8 characters.");
        }
        if (response.equals("FAILED,CANNOT_LOCK_SELF")) {
            logTechnicalDetail("Server refused locking your own account: " + response);
            throw new ApiException("You cannot lock your own account.");
        }
        if (response.equals("FAILED,LAST_ADMIN")) {
            logTechnicalDetail("Server refused locking the last active administrator: " + response);
            throw new ApiException("This is the only administrator who can still sign in, so it cannot be "
                    + "locked. Activate or create another administrator first.");
        }
        if (response.equals("FAILED,ALREADY_LOCKED")) {
            throw new ApiException("That account is already locked.");
        }
        if (response.equals("FAILED,NOT_LOCKED")) {
            throw new ApiException("That account is not locked.");
        }
        if (response.startsWith("FAILED,NO_SUCH_ACCOUNT")) {
            throw new ApiException("That account no longer exists.");
        }
        if (response.equals("FAILED,EMPLOYEE_ID_TAKEN")) {
            logTechnicalDetail("Server refused a duplicate employee id: " + response);
            throw new ApiException("That employee id is already used by someone else. Pick another four digits.");
        }
        if (response.equals("FAILED,INVALID_EMPLOYEE_ID")) {
            logTechnicalDetail("Server refused an employee id that is not four digits: " + response);
            throw new ApiException("An employee id has to be exactly four digits, for example 3142.");
        }
        if (response.equals("FAILED,REPLY_TOO_LARGE")) {
            logTechnicalDetail("Server reply was too large to send: " + response);
            throw new ApiException("The server's reply was too large to display.");
        }
        if (response.startsWith("DENIED,REGISTRATION_FIRST_ADMIN_LOCAL")) {
            logTechnicalDetail("Server refused first-account creation from a remote machine: " + response);
            throw new ApiException("This vault has no accounts yet. The first account becomes the "
                    + "administrator, and it can only be created on the computer that runs the vault server.");
        }
        if (response.startsWith("DENIED,PAYLOAD_TOO_LARGE")) {
            logTechnicalDetail("Server rejected an oversized request: " + response);
            throw new ApiException("That request is too large to send. Please shorten it and try again.");
        }
        if (response.startsWith("DENIED,SYSTEM_FROZEN")) {
            throw new ApiException("The vault is currently frozen by an administrator.");
        }
        if (response.startsWith("DENIED,UNAUTHENTICATED")) {
            logTechnicalDetail("Server rejected unauthenticated command: " + response);
            throw new ApiException("Your session is not active. Please sign in again.");
        }
        if (response.startsWith("DENIED,Unauthorized")) {
            logTechnicalDetail("Server denied unauthorized command: " + response);
            throw new ApiException("You do not have permission to perform that action.");
        }
        if (response.startsWith("DENIED,")) {
            logTechnicalDetail("Server denied command with raw status: " + response);
            throw new ApiException("The server declined that request.");
        }
        return response;
    }

    private void closeSocketLocked() {
        if (in != null) {
            try {
                in.close();
            } catch (IOException e) {
                logTechnicalDetail("Error closing input stream: " + e.getMessage());
            }
            in = null;
        }
        if (out != null) {
            out.close();
            out = null;
        }
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException e) {
                logTechnicalDetail("Error closing socket: " + e.getMessage());
            }
            socket = null;
        }
    }

    private static boolean hasDisallowedControlOrDelimiter(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ',' || c == '\n' || c == '\r' || Character.isISOControl(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasNewlineOrComma(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ',' || c == '\n' || c == '\r') {
                return true;
            }
        }
        return false;
    }

    private static void logTechnicalDetail(String detail) {
        System.err.println("[ApiClient] " + detail);
    }

    private static final class TransportException extends Exception {

        TransportException(String message) {
            super(message);
        }

        TransportException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public static class ApiException extends Exception {

        public ApiException(String message) {
            super(message);
        }

        public ApiException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}