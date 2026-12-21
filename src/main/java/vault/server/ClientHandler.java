package vault.server;

import vault.security.FileAccess;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.StringReader;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import vault.core.EmployeeId;
import vault.core.ReplyFraming;

public class ClientHandler extends Thread {

    private final Socket socket;

    private static final Object FILE_LOCK = new Object();

    private static final Path DATA_DIR = resolveDataDir();
    private static final Path USERS_FILE = DATA_DIR.resolve("users.txt");
    private static final Path PERSONAL_VAULT = DATA_DIR.resolve("personal_vault.txt");
    private static final Path COMPANY_VAULT = DATA_DIR.resolve("company_vault.txt");
    private static final Path PERMISSIONS_FILE = DATA_DIR.resolve("permissions.txt");
    private static final Path USER_KEYS_FILE = DATA_DIR.resolve("user_keys.txt");
    private static final Path COMPANY_KEYS_FILE = DATA_DIR.resolve("company_keys.txt");
    private static final Path AUDIT_LOG_FILE = DATA_DIR.resolve("audit_log.txt");
    private static final Path BACKUPS_DIR = DATA_DIR.resolve("backups");

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int HASH_ITERATIONS = 600000;
    private static final int MIN_PASSWORD_LENGTH = 8;

    /** Failed sign-ins allowed for one id inside the window before the id is paused. */
    private static final int MAX_FAILED_SIGN_INS = 5;
    /** How long failed sign-ins are remembered for the count above. */
    private static final long FAILED_SIGN_IN_WINDOW_MS = 10L * 60L * 1000L;
    /** How long an id is paused once it has used up its attempts. */
    private static final long SIGN_IN_PAUSE_MS = 5L * 60L * 1000L;
    private static final int KEY_LENGTH = 256;
    private static final int READ_TIMEOUT_MS = 10000;
    private static final int MAX_LINE_LENGTH = 8192;

    /** The server only ever stores key material as opaque base64; it never decodes or uses it. */
    private static final int MAX_KEY_SALT_LENGTH = 200;
    private static final int MAX_PUBLIC_KEY_LENGTH = 2000;
    private static final int MAX_WRAPPED_KEY_LENGTH = 6000;
    private static final String COMPANY_ROW_FORMAT_V2 = "v2";

    /** An account that can sign in. Rows written before this column existed are read as active. */
    /** Once the audit log passes this size it moves aside and a fresh one starts. */
    private static final long MAX_LOG_BYTES = 512L * 1024L;

    private static final String STATUS_ACTIVE = "ACTIVE";
    /** A sign-up that is waiting for an administrator to let it in. It cannot sign in. */
    private static final String STATUS_PENDING = "PENDING";
    /** An account an administrator has switched off. It cannot sign in until it is unlocked. */
    private static final String STATUS_LOCKED = "LOCKED";

    /** Set when an employee has left: they lose every shared password and cannot sign in again. */
    private static final String STATUS_OFFBOARDED = "OFFBOARDED";

    private static volatile boolean systemFrozen = false;

    /**
     * Failed sign-ins per id, kept in memory only.
     *
     * <p>A restart of the server forgets them, which is the price of not writing anything extra to
     * disk: the pause lasts as long as the server runs, and counting starts again after a restart.
     * It is a brake on guessing, not a permanent lock.
     */
    private static final java.util.Map<String, SignInAttempts> SIGN_IN_ATTEMPTS =
            new java.util.concurrent.ConcurrentHashMap<>();

    private static final class SignInAttempts {
        private int failures;
        private long firstFailureAt;
        private long pausedUntil;
    }

    private String authenticatedUserId = null;
    private String authenticatedRole = null;

    public ClientHandler(Socket socket) {
        this.socket = socket;
    }

    private static Path resolveDataDir() {
        String userHome = System.getProperty("user.home");
        if (userHome == null || userHome.isBlank()) {
            return Paths.get(".vaultsecurity", "server-data").toAbsolutePath().normalize();
        }
        return Paths.get(userHome, ".vaultsecurity", "server-data").toAbsolutePath().normalize();
    }

    private static void ensureDataDirExists() {
        try {
            Files.createDirectories(DATA_DIR);
            FileAccess.lockDown(DATA_DIR);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to create server data directory: " + DATA_DIR, e);
        }
    }

    private static void createBackup(Path targetFile) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(targetFile)) {
                return;
            }
            try {
                Files.createDirectories(BACKUPS_DIR);
                FileAccess.lockDown(BACKUPS_DIR);
                String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
                Path dest = BACKUPS_DIR.resolve(targetFile.getFileName().toString() + "_" + timestamp + ".bak");
                Files.copy(targetFile, dest, StandardCopyOption.REPLACE_EXISTING);
                appendLogLocked("SYSTEM: Snapshot backup created for " + targetFile.getFileName());
            } catch (IOException e) {
                appendLogLocked("ERROR: Backup failed for " + targetFile.getFileName() + ": " + e.getMessage());
            }
        }
    }

    private static void appendLog(String message) {
        synchronized (FILE_LOCK) {
            appendLogLocked(message);
        }
    }

    /** Opens a vault file and keeps it to the account that runs the server. */
    private static FileOutputStream openPrivate(Path file, boolean append) throws IOException {
        if (file.getParent() != null) {
            FileAccess.lockDown(file.getParent());
        }
        FileOutputStream stream = new FileOutputStream(file.toFile(), append);
        FileAccess.lockDown(file);
        return stream;
    }

    /** Keeps the audit log from growing forever: one previous file, then a fresh one. */
    private static void rotateLogIfNeededLocked() {
        try {
            if (!Files.exists(AUDIT_LOG_FILE) || Files.size(AUDIT_LOG_FILE) < MAX_LOG_BYTES) {
                return;
            }
            Path previous = AUDIT_LOG_FILE.resolveSibling("audit_log.1.txt");
            Files.deleteIfExists(previous);
            Files.move(AUDIT_LOG_FILE, previous, StandardCopyOption.REPLACE_EXISTING);
            FileAccess.lockDown(previous);
        } catch (IOException e) {
            System.err.println("[AuditLog] Could not rotate the log: " + e.getMessage());
        }
    }

    private static void appendLogLocked(String message) {
        ensureDataDirExists();
        rotateLogIfNeededLocked();
        String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(openPrivate(AUDIT_LOG_FILE, true), StandardCharsets.UTF_8)
        )) {
            writer.write("[" + timestamp + "] " + message);
            writer.newLine();
        } catch (IOException e) {
            System.err.println("[AuditLog] Failed to write log entry: " + e.getMessage());
        }
    }

    private boolean isAuthenticated() {
        return authenticatedUserId != null && authenticatedRole != null;
    }

    private boolean isAdmin() {
        return isAuthenticated() && "ADMIN".equalsIgnoreCase(authenticatedRole);
    }

    /** True when this connection comes from the same machine as the server. */
    private boolean isLocalConnection() {
        if (socket == null || socket.getInetAddress() == null) {
            return false;
        }
        return socket.getInetAddress().isLoopbackAddress();
    }

    private static boolean isSafeText(String input) {
        if (input == null) {
            return false;
        }
        String trimmed = input.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c == ',' || c == '\n' || c == '\r' || Character.isISOControl(c)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSafeCipherPayload(String input) {
        if (input == null || input.isBlank()) {
            return false;
        }
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == ',' || c == '\n' || c == '\r' || Character.isISOControl(c)) {
                return false;
            }
        }
        return true;
    }

    @Override
    public void run() {
        ensureDataDirExists();
        try (Socket activeSocket = socket) {
            activeSocket.setSoTimeout(READ_TIMEOUT_MS);

            try (
                    BufferedReader in = new BufferedReader(
                            new InputStreamReader(activeSocket.getInputStream(), StandardCharsets.UTF_8)
                    );
                    ReplyFraming.Writer out = new ReplyFraming.Writer(
                            new OutputStreamWriter(activeSocket.getOutputStream(), StandardCharsets.UTF_8),
                            true
                    )
            ) {
                String request;
                while ((request = in.readLine()) != null) {
                    if (request.length() > MAX_LINE_LENGTH) {
                        out.println("DENIED,PAYLOAD_TOO_LARGE");
                        continue;
                    }
                    if (request.indexOf('\r') >= 0 || request.indexOf('\n') >= 0) {
                        out.println("DENIED,INVALID_INPUT");
                        continue;
                    }

                    String[] parts = request.split(",", -1);
                    if (parts.length == 0) {
                        continue;
                    }
                    String command = parts[0].trim().toUpperCase();

                    if (command.equals("LOGIN") && parts.length == 3) {
                        String userId = parts[1].trim().toUpperCase();
                        String password = parts[2];
                        if (password.isEmpty() || !isSafeText(userId)) {
                            appendLog("Failed login attempt for user '" + userId + "' (empty or invalid input)");
                            out.println("FAILED");
                            continue;
                        }
                        if (isSignInPaused(userId)) {
                            appendLog("SIGN-IN BLOCKED: '" + userId + "' is paused after too many failed attempts");
                            out.println("DENIED,TOO_MANY_ATTEMPTS");
                            continue;
                        }
                        String role = validateLogin(userId, password);
                        if (role != null && isLockedAccountLocked(userId)) {
                            appendLog("SIGN-IN BLOCKED: account '" + userId + "' is locked");
                            out.println("DENIED,ACCOUNT_LOCKED");
                            continue;
                        }
                        if (role != null && isOffboardedAccountLocked(userId)) {
                            appendLog("SIGN-IN BLOCKED: account '" + userId + "' was offboarded");
                            out.println("DENIED,ACCOUNT_OFFBOARDED");
                            continue;
                        }
                        if (role != null && isPendingAccountLocked(userId)) {
                            // The password was right, so this is a real account; it is just not
                            // allowed in yet.
                            appendLog("SIGN-IN BLOCKED: account '" + userId + "' is waiting for approval");
                            out.println("DENIED,ACCOUNT_PENDING");
                            continue;
                        }
                        if (role != null) {
                            this.authenticatedUserId = userId;
                            this.authenticatedRole = role.trim().toUpperCase();
                            clearFailedSignIns(userId);
                            appendLog("SIGN-IN: " + userId + " signed in as " + this.authenticatedRole);
                            out.println("SUCCESS," + this.authenticatedRole);
                        } else {
                            this.authenticatedUserId = null;
                            this.authenticatedRole = null;
                            recordFailedSignIn(userId);
                            appendLog("Failed login attempt for user '" + userId + "'");
                            out.println("FAILED");
                        }
                        continue;
                    }

                    if (command.equals("REGISTER") && (parts.length == 3 || parts.length == 4)) {
                        String password = parts[1];
                        String fullName = parts[2].trim();
                        String chosenId = parts.length == 4 ? parts[3].trim() : "";
                        if (password.isEmpty() || !isSafeText(fullName) || password.indexOf(',') >= 0
                                || password.indexOf('\n') >= 0 || password.indexOf('\r') >= 0) {
                            out.println("FAILED,Invalid registration fields");
                            continue;
                        }
                        if (password.length() < MIN_PASSWORD_LENGTH) {
                            out.println("FAILED,PASSWORD_TOO_SHORT");
                            continue;
                        }

                        // A person may pick their own four digits, in the same form the sign-in
                        // screen uses. Blank means the server picks one.
                        String requestedId = null;
                        if (!chosenId.isEmpty()) {
                            try {
                                requestedId = EmployeeId.fromFourDigits(chosenId);
                            } catch (IllegalArgumentException e) {
                                out.println("FAILED,INVALID_EMPLOYEE_ID");
                                continue;
                            }
                        }

                        // The first account and every later one are decided under the same lock, so
                        // two people signing up at once on an empty vault cannot both become admin.
                        String createdId;
                        synchronized (FILE_LOCK) {
                            if (!hasAnyAccountLocked()) {
                                if (!isLocalConnection()) {
                                    appendLog("SECURITY: Refused first-account creation from a remote address");
                                    out.println("DENIED,REGISTRATION_FIRST_ADMIN_LOCAL");
                                    continue;
                                }
                                // A brand-new vault has no administrator yet. The first account,
                                // created on the server's own machine, is that administrator.
                                createdId = requestedId != null ? requestedId : generateUniqueId();
                                if (userExistsLocked(createdId)) {
                                    out.println("FAILED,EMPLOYEE_ID_TAKEN");
                                    continue;
                                }
                                saveUser(createdId, password, "ADMIN", fullName, STATUS_ACTIVE);
                                appendLog("SYSTEM: First account created as the administrator -> "
                                        + fullName + " (" + createdId + ")");
                            } else if (isAdmin()) {
                                // An administrator adding somebody from inside the app: the account
                                // works straight away.
                                createdId = requestedId != null ? requestedId : generateUniqueId();
                                if (userExistsLocked(createdId)) {
                                    out.println("FAILED,EMPLOYEE_ID_TAKEN");
                                    continue;
                                }
                                saveUser(createdId, password, "USER", fullName, STATUS_ACTIVE);
                                appendLog("ADMIN ACTION: " + this.authenticatedUserId
                                        + " created a new employee account -> " + fullName
                                        + " (" + createdId + ")");
                            } else {
                                // Anyone else signing up: the account is written down, is always a
                                // plain employee, and waits for an administrator to let it in.
                                createdId = requestedId != null ? requestedId : generateUniqueId();
                                if (userExistsLocked(createdId)) {
                                    out.println("FAILED,EMPLOYEE_ID_TAKEN");
                                    continue;
                                }
                                saveUser(createdId, password, "USER", fullName, STATUS_PENDING);
                                appendLog("SIGN-UP: new employee account created -> "
                                        + fullName + " (" + createdId + ")");
                            }
                        }
                        out.println("SUCCESS," + createdId);
                        continue;
                    }

                    if (!isAuthenticated()) {
                        out.println("DENIED,UNAUTHENTICATED");
                        continue;
                    }

                    String callerId = this.authenticatedUserId;

                    if (command.equals("ALERT") && parts.length >= 3) {
                        String type = parts[2].trim();
                        if (!isSafeText(type)) {
                            out.println("FAILED,Invalid alert payload");
                            continue;
                        }
                        appendLog("SECURITY ALERT: " + type + " triggered by " + callerId);
                        if (type.contains("DURESS_PASSWORD")) {
                            systemFrozen = true;
                            appendLog("CRITICAL: DURESS PROTOCOL ACTIVATED. ENTIRE SYSTEM IS NOW FROZEN.");
                        }
                        out.println("SUCCESS");
                        continue;
                    }

                    if (systemFrozen && !isAdmin()) {
                        out.println("DENIED,SYSTEM_FROZEN");
                        continue;
                    }

                    if (command.equals("PANIC") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String action = parts[2].trim().toUpperCase();
                        if (!action.equals("LOCK") && !action.equals("UNLOCK")) {
                            out.println("FAILED,Invalid panic action");
                            continue;
                        }
                        systemFrozen = action.equals("LOCK");
                        appendLog("EMERGENCY: SYSTEM " + (systemFrozen ? "LOCKED" : "UNLOCKED") + " BY " + callerId + ".");
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("ADMIN_CREATE_USER") && parts.length == 4) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String newPassword = parts[2];
                        String employeeName = parts[3].trim();
                        if (newPassword.isEmpty() || !isSafeText(employeeName) || newPassword.indexOf(',') >= 0
                                || newPassword.indexOf('\n') >= 0 || newPassword.indexOf('\r') >= 0) {
                            out.println("FAILED,Invalid user details");
                            continue;
                        }
                        String newEmpId = generateUniqueId();
                        saveUser(newEmpId, newPassword, "USER", employeeName, STATUS_ACTIVE);
                        appendLog("ADMIN ACTION: " + callerId + " created a new employee account -> " + employeeName + " (" + newEmpId + ")");
                        out.println("SUCCESS," + newEmpId);
                        continue;
                    }

                    if (command.equals("LOOKUP_USER") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        if (!isSafeText(targetId)) {
                            out.println("FAILED,Invalid ID");
                            continue;
                        }
                        out.println("USER_NAME," + lookupEmployeeName(targetId));
                        continue;
                    }

                    if (command.equals("MY_NAME") && parts.length == 1) {
                        // The signed-in person's own name, and nothing about anyone else.
                        if (callerId == null || callerId.isBlank()) {
                            out.println("DENIED,Not signed in");
                            continue;
                        }
                        out.println("MY_NAME," + lookupEmployeeName(callerId));
                        continue;
                    }

                    if (command.equals("GET_PENDING_USERS") && parts.length == 2) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        StringBuilder pending = new StringBuilder("PENDING_LIST");
                        for (String[] waiting : pendingAccountsLocked()) {
                            pending.append(',').append(waiting[0]).append('|').append(waiting[1]);
                        }
                        out.println(pending.toString());
                        continue;
                    }

                    if (command.equals("GET_ALL_ACCOUNTS") && parts.length == 2) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        StringBuilder accounts = new StringBuilder("ACCOUNTS");
                        for (String[] row : accountRowsLocked()) {
                            accounts.append(',').append(row[0]).append('|').append(row[2])
                                    .append('|').append(row[1]);
                        }
                        out.println(accounts.toString());
                        continue;
                    }

                    if (command.equals("LOCK_USER") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        String[] target = isSafeText(targetId) ? findAccountLocked(targetId) : null;
                        if (target == null) {
                            out.println("FAILED,NO_SUCH_ACCOUNT");
                            continue;
                        }
                        if (target[0].equalsIgnoreCase(callerId)) {
                            out.println("FAILED,CANNOT_LOCK_SELF");
                            continue;
                        }
                        if (STATUS_LOCKED.equalsIgnoreCase(target[1])) {
                            out.println("FAILED,ALREADY_LOCKED");
                            continue;
                        }
                        if ("ADMIN".equalsIgnoreCase(target[3]) && !hasOtherActiveAdminLocked(target[0])) {
                            // The vault must always keep one administrator who can sign in.
                            out.println("FAILED,LAST_ADMIN");
                            continue;
                        }
                        if (!setAccountStatusLocked(target[0], STATUS_LOCKED)) {
                            out.println("FAILED,COULD_NOT_LOCK");
                            continue;
                        }
                        appendLog("ADMIN ACTION: " + callerId + " locked the account " + target[0]);
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("UNLOCK_USER") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        String[] target = isSafeText(targetId) ? findAccountLocked(targetId) : null;
                        if (target == null) {
                            out.println("FAILED,NO_SUCH_ACCOUNT");
                            continue;
                        }
                        if (!STATUS_LOCKED.equalsIgnoreCase(target[1])) {
                            out.println("FAILED,NOT_LOCKED");
                            continue;
                        }
                        if (!setAccountStatusLocked(target[0], STATUS_ACTIVE)) {
                            out.println("FAILED,COULD_NOT_UNLOCK");
                            continue;
                        }
                        appendLog("ADMIN ACTION: " + callerId + " unlocked the account " + target[0]);
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("ACTIVATE_USER") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        if (!isSafeText(targetId) || !isPendingAccountLocked(targetId)) {
                            out.println("FAILED,NO_SUCH_PENDING_ACCOUNT");
                            continue;
                        }
                        if (!setAccountStatusLocked(targetId, STATUS_ACTIVE)) {
                            out.println("FAILED,COULD_NOT_ACTIVATE");
                            continue;
                        }
                        appendLog("ADMIN ACTION: " + callerId + " activated the account " + targetId);
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("REJECT_USER") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        if (!isSafeText(targetId) || !isPendingAccountLocked(targetId)) {
                            out.println("FAILED,NO_SUCH_PENDING_ACCOUNT");
                            continue;
                        }
                        // A waiting account has never signed in, so it has no vault entries, no
                        // shared access and no key material to clean up: the row is all there is.
                        if (!deleteAccountLocked(targetId)) {
                            out.println("FAILED,COULD_NOT_REJECT");
                            continue;
                        }
                        appendLog("ADMIN ACTION: " + callerId + " rejected the sign-up " + targetId);
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("OFFBOARD_USER") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        String[] target = isSafeText(targetId) ? findAccountLocked(targetId) : null;
                        if (target == null) {
                            out.println("FAILED,NO_SUCH_ACCOUNT");
                            continue;
                        }
                        if (target[0].equalsIgnoreCase(callerId)) {
                            out.println("FAILED,CANNOT_OFFBOARD_SELF");
                            continue;
                        }
                        if (STATUS_OFFBOARDED.equalsIgnoreCase(target[1])) {
                            out.println("FAILED,ALREADY_OFFBOARDED");
                            continue;
                        }
                        if ("ADMIN".equalsIgnoreCase(target[3]) && !hasOtherActiveAdminLocked(target[0])) {
                            out.println("FAILED,LAST_ADMIN");
                            continue;
                        }
                        List<String> sharedSites = revokeEverySharedSiteLocked(target[0]);
                        if (sharedSites == null) {
                            out.println("FAILED,COULD_NOT_OFFBOARD");
                            continue;
                        }
                        if (!setAccountStatusLocked(target[0], STATUS_OFFBOARDED)) {
                            // Leave the account as it was rather than half offboarded.
                            for (String site : sharedSites) {
                                grantAccess(target[0], site);
                            }
                            out.println("FAILED,COULD_NOT_OFFBOARD");
                            continue;
                        }
                        String who = target[2] == null || target[2].isBlank() ? target[0] : target[2];
                        appendLog("ADMIN ACTION: " + callerId + " offboarded " + who + " (" + target[0] + ")"
                                + (sharedSites.isEmpty()
                                ? "; no shared passwords were held"
                                : "; revoked shared access to " + sharedSites.size() + " password(s): "
                                        + String.join(", ", sharedSites)));
                        out.println("OFFBOARDED," + sharedSites.size() + "," + String.join(";", sharedSites));
                        continue;
                    }

                    if (command.equals("GET_PERMITTED_USERS") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String website = parts[2].trim().toLowerCase();
                        if (!isSafeText(website)) {
                            out.println("FAILED,Invalid website");
                            continue;
                        }

                        StringBuilder sb = new StringBuilder();
                        synchronized (FILE_LOCK) {
                            if (Files.exists(PERMISSIONS_FILE)) {
                                try (BufferedReader reader = new BufferedReader(
                                        new InputStreamReader(new FileInputStream(PERMISSIONS_FILE.toFile()), StandardCharsets.UTF_8)
                                )) {
                                    String line;
                                    while ((line = reader.readLine()) != null) {
                                        String[] p = line.split(",");
                                        if (p.length >= 2 && p[1].equalsIgnoreCase(website)) {
                                            String empId = p[0];
                                            String grantedAt = p.length >= 3 ? p[2] : "Legacy Access";
                                            String realName = lookupEmployeeNameLocked(empId);
                                            sb.append(empId).append(";").append(realName).append(";").append(grantedAt).append(";;");
                                        }
                                    }
                                } catch (IOException e) {
                                    appendLogLocked("ERROR: Failed reading permissions file: " + e.getMessage());
                                }
                            }
                        }
                        out.println("PERMITTED_USERS," + sb);
                        continue;
                    }

                    if (command.equals("UPDATE_PASS") && (parts.length == 4 || parts.length == 5
                            || parts.length == 6)) {
                        String oldPassword = parts[2];
                        String newPassword = parts[3];
                        String rewrappedKey = parts.length >= 5 ? parts[4].trim() : "";
                        String rewrappedVaultKey = parts.length == 6 ? parts[5].trim() : "";
                        if (oldPassword.isEmpty() || newPassword.isEmpty()
                                || newPassword.indexOf(',') >= 0 || newPassword.indexOf('\n') >= 0
                                || newPassword.indexOf('\r') >= 0) {
                            out.println("FAILED");
                            continue;
                        }
                        if (newPassword.length() < MIN_PASSWORD_LENGTH) {
                            out.println("FAILED,PASSWORD_TOO_SHORT");
                            continue;
                        }
                        if ((!rewrappedKey.isEmpty() && !isValidBase64Field(rewrappedKey, MAX_WRAPPED_KEY_LENGTH))
                                || (!rewrappedVaultKey.isEmpty()
                                && !isValidBase64Field(rewrappedVaultKey, MAX_WRAPPED_KEY_LENGTH))) {
                            out.println("FAILED,INVALID_KEY_MATERIAL");
                            continue;
                        }
                        if (validateLogin(callerId, oldPassword) == null) {
                            appendLog("Failed password change attempt (invalid current password) for user '" + callerId + "'");
                            out.println("FAILED");
                            continue;
                        }
                        // Nothing has to be re-encrypted any more: the personal vault key and the
                        // account private key are both re-wrapped under the new password and the
                        // account row is written once. Shared entries are untouched.
                        out.println(changePasswordAndKeyWrap(callerId, oldPassword, newPassword,
                                rewrappedKey, rewrappedVaultKey));
                        continue;
                    }

                    if (command.equals("GET_ALL_PERS") && parts.length == 2) {
                        out.println("ALL_PERS," + getAllPersonalData(callerId));
                        continue;
                    }

                    if (command.equals("SAVE_PERS") && parts.length == 5) {
                        String website = parts[2].trim();
                        String encUser = parts[3].trim();
                        String encPass = parts[4].trim();
                        if (!isSafeText(website) || !isSafeCipherPayload(encUser) || !isSafeCipherPayload(encPass)) {
                            out.println("FAILED");
                            continue;
                        }
                        saveToPersonalVault(callerId, website, encUser, encPass);
                        // The site name is left out on purpose: a personal entry is nobody else's
                        // business, not even in the log.
                        appendLog("VAULT: " + callerId + " saved a personal entry");
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("SAVE_COMP") && parts.length == 5) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String website = parts[2].trim();
                        String encUser = parts[3].trim();
                        String encPass = parts[4].trim();
                        if (!isSafeText(website) || !isSafeCipherPayload(encUser) || !isSafeCipherPayload(encPass)) {
                            out.println("FAILED");
                            continue;
                        }
                        saveToCompanyVault(website, encUser, encPass);
                        out.println("SUCCESS");
                        continue;
                    }

                    if (command.equals("GET_PERS") && parts.length == 3) {
                        String website = parts[2].trim();
                        if (!isSafeText(website)) {
                            out.println("NOT_FOUND");
                            continue;
                        }
                        String res = getFromPersonalVault(callerId, website);
                        out.println(res != null ? "FOUND," + res : "NOT_FOUND");
                        continue;
                    }

                    if (command.equals("DELETE_PERS") && parts.length == 3) {
                        String website = parts[2].trim();
                        if (!isSafeText(website)) {
                            out.println("FAILED,Invalid website");
                            continue;
                        }
                        // The row is matched with the caller's own id in front, so one employee can
                        // never reach another employee's personal entries.
                        boolean removed = removeRowLogic(PERSONAL_VAULT, callerId + "," + website);
                        if (removed) {
                            appendLog("VAULT: " + callerId + " deleted a personal entry");
                            out.println("SUCCESS,Entry deleted.");
                        } else {
                            out.println("NOT_FOUND,No saved password for that website.");
                        }
                        continue;
                    }

                    if (command.equals("GET_COMP") && parts.length == 4) {
                        String website = parts[3].trim().toLowerCase();
                        if (!isSafeText(website)) {
                            out.println("NOT_FOUND");
                            continue;
                        }
                        if (!isAdmin() && !hasPermission(callerId, website)) {
                            appendLog("SECURITY ALERT: Unauthorized fetch attempt by " + callerId + " on " + website);
                            out.println("NOT_FOUND");
                            continue;
                        }
                        out.println(describeCompanyEntry(callerId, website));
                        continue;
                    }

                    if (command.equals("SUGGEST") && parts.length >= 4) {
                        String space = parts[2].trim().toUpperCase();
                        String query = parts.length >= 5 ? parts[4].trim() : "";
                        out.println("SUGGESTIONS," + getSearchSuggestions(callerId, isAdmin(), space, query));
                        continue;
                    }

                    if (command.equals("STATS") && parts.length == 3) {
                        out.println("STATS," + getVaultStats(callerId, isAdmin()));
                        continue;
                    }

                    if (command.equals("GRANT") && parts.length == 4) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String empId = parts[1].trim().toUpperCase();
                        String website = parts[2].trim().toLowerCase();
                        String wrappedKey = parts[3].trim();
                        if (!isSafeText(empId) || !isSafeText(website)
                                || !isValidBase64Field(wrappedKey, MAX_WRAPPED_KEY_LENGTH)) {
                            out.println("FAILED,Invalid grant parameters");
                            continue;
                        }
                        out.println(grantAccessWithKey(callerId, empId, website, wrappedKey));
                        continue;
                    }

                    if (command.equals("GRANT") && parts.length == 3) {
                        // A permission row without a wrapped key cannot open anything: the entry is
                        // encrypted with a data key that this employee would never be able to unwrap.
                        appendLog("SECURITY: Grant without key material refused for " + parts[1].trim().toUpperCase());
                        out.println("FAILED,KEY_REQUIRED");
                        continue;
                    }

                    if (command.equals("REVOKE") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String empId = parts[1].trim().toUpperCase();
                        String website = parts[2].trim().toLowerCase();
                        if (!isSafeText(empId) || !isSafeText(website)) {
                            out.println("FAILED,Invalid revoke parameters");
                            continue;
                        }
                        out.println(revokeAccessAndKey(empId, website) ? "SUCCESS,Access revoked." : "FAILED,Permission not found.");
                        continue;
                    }

                    if (command.equals("GET_MY_KEY") && (parts.length == 1 || parts.length == 2)) {
                        AccountKeyRow row = readAccountKey(callerId);
                        out.println(row == null
                                ? "NO_KEY"
                                : "MY_KEY," + row.salt + "," + row.publicKey + "," + row.wrappedPrivateKey
                                + (row.wrappedPersonalVaultKey == null ? "" : "," + row.wrappedPersonalVaultKey));
                        continue;
                    }

                    if (command.equals("SET_MY_KEY") && (parts.length == 5 || parts.length == 6)) {
                        String salt = parts[2].trim();
                        String publicKey = parts[3].trim();
                        String wrappedPrivateKey = parts[4].trim();
                        String wrappedVaultKey = parts.length == 6 ? parts[5].trim() : "";
                        if (!isValidBase64Field(salt, MAX_KEY_SALT_LENGTH)
                                || !isValidBase64Field(publicKey, MAX_PUBLIC_KEY_LENGTH)
                                || !isValidBase64Field(wrappedPrivateKey, MAX_WRAPPED_KEY_LENGTH)
                                || (!wrappedVaultKey.isEmpty()
                                && !isValidBase64Field(wrappedVaultKey, MAX_WRAPPED_KEY_LENGTH))) {
                            out.println("FAILED,INVALID_KEY_MATERIAL");
                            continue;
                        }
                        if (readAccountKey(callerId) != null) {
                            appendLog("SECURITY: Refused to replace existing account key material for " + callerId);
                            out.println("FAILED,KEY_EXISTS");
                            continue;
                        }
                        if (writeAccountKey(callerId, salt, publicKey, wrappedPrivateKey,
                                wrappedVaultKey.isEmpty() ? null : wrappedVaultKey)) {
                            appendLog("SYSTEM: Account key material registered for " + callerId);
                            out.println("SUCCESS");
                        } else {
                            out.println("FAILED,KEY_STORE_ERROR");
                        }
                        continue;
                    }

                    if (command.equals("SET_MY_VAULT_KEY") && parts.length == 2) {
                        String wrappedVaultKey = parts[1].trim();
                        if (!isValidBase64Field(wrappedVaultKey, MAX_WRAPPED_KEY_LENGTH)) {
                            out.println("FAILED,INVALID_KEY_MATERIAL");
                            continue;
                        }
                        AccountKeyRow existing = readAccountKey(callerId);
                        if (existing == null) {
                            out.println("FAILED,NO_KEY");
                            continue;
                        }
                        if (existing.wrappedPersonalVaultKey != null) {
                            appendLog("SECURITY: Refused to replace the personal vault key for " + callerId);
                            out.println("FAILED,VAULT_KEY_EXISTS");
                            continue;
                        }
                        if (writeAccountKey(callerId, existing.salt, existing.publicKey,
                                existing.wrappedPrivateKey, wrappedVaultKey)) {
                            appendLog("SYSTEM: Personal vault key registered for " + callerId);
                            out.println("SUCCESS");
                        } else {
                            out.println("FAILED,KEY_STORE_ERROR");
                        }
                        continue;
                    }

                    if (command.equals("LOOKUP_PUBKEY") && parts.length == 3) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String targetId = parts[2].trim().toUpperCase();
                        if (!isSafeText(targetId)) {
                            out.println("FAILED,Invalid ID");
                            continue;
                        }
                        AccountKeyRow row = readAccountKey(targetId);
                        out.println(row == null ? "NO_KEY" : "PUBKEY," + row.publicKey);
                        continue;
                    }

                    if (command.equals("SAVE_COMP_V2") && parts.length == 6) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        String website = parts[2].trim().toLowerCase();
                        String encUser = parts[3].trim();
                        String encPass = parts[4].trim();
                        String wrappedKey = parts[5].trim();
                        if (!isSafeText(website) || !isSafeCipherPayload(encUser) || !isSafeCipherPayload(encPass)
                                || !isValidBase64Field(wrappedKey, MAX_WRAPPED_KEY_LENGTH)) {
                            out.println("FAILED,Invalid shared entry");
                            continue;
                        }
                        out.println(saveSharedEntry(callerId, website, encUser, encPass, wrappedKey));
                        continue;
                    }

                    if (command.equals("UPDATE_COMP") && parts.length == 5) {
                        String website = parts[2].trim().toLowerCase();
                        String encUser = parts[3].trim();
                        String encPass = parts[4].trim();
                        if (!isSafeText(website) || !isSafeCipherPayload(encUser) || !isSafeCipherPayload(encPass)) {
                            out.println("FAILED,Invalid shared entry");
                            continue;
                        }
                        out.println(updateSharedEntry(callerId, isAdmin(), website, encUser, encPass));
                        continue;
                    }

                    if (command.equals("DELETE_COMP") && parts.length == 3) {
                        String website = parts[2].trim().toLowerCase();
                        if (!isSafeText(website)) {
                            out.println("FAILED,Invalid website");
                            continue;
                        }
                        out.println(deleteSharedEntry(callerId, isAdmin(), website));
                        continue;
                    }

                    if (command.equals("GET_LOGS") && parts.length == 2) {
                        if (!isAdmin()) {
                            out.println("DENIED,Unauthorized");
                            continue;
                        }
                        out.println("LOGS," + getAuditLogs());
                        continue;
                    }

                    // An unknown or malformed command is answered instead of leaving the client
                    // waiting for a reply that never comes.
                    appendLog("SECURITY: Unsupported request received from " + callerId);
                    out.println("FAILED,UNSUPPORTED_REQUEST");
                }
            }
        } catch (SocketTimeoutException ignored) {
            // Connection timed out waiting for client input
        } catch (IOException e) {
            System.err.println("[ClientHandler] Connection error: " + e.getMessage());
        } finally {
            this.authenticatedUserId = null;
            this.authenticatedRole = null;
        }
    }

    private static String generateUniqueId() {
        synchronized (FILE_LOCK) {
            String id;
            boolean exists;
            do {
                id = "EMP-" + (1000 + SECURE_RANDOM.nextInt(9000));
                exists = userExistsLocked(id);
            } while (exists);
            return id;
        }
    }

    private static boolean userExistsLocked(String id) {
        if (!Files.exists(USERS_FILE)) {
            return false;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(",");
                if (parts.length >= 1 && parts[0].equalsIgnoreCase(id)) {
                    return true;
                }
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed checking user existence: " + e.getMessage());
        }
        return false;
    }

    /**
     * True when at least one account row exists. A missing, empty or unreadable file is treated as
     * holding accounts, so a damaged account file can never re-open first-time setup.
     */
    private static boolean hasAnyAccountLocked() {
        if (!Files.exists(USERS_FILE) || !Files.isRegularFile(USERS_FILE)) {
            return false;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isBlank()) {
                    return true;
                }
            }
            return false;
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed reading the account list: " + e.getMessage());
            return true;
        }
    }

    /**
     * Appends one account row: {@code id,salt,hash,role,fullName,status}.
     *
     * <p>Older files have five columns and no status; a row without one is read as an active
     * account, so nothing has to be migrated.
     */
    private static void saveUser(String id, String pass, String role, String fullName, String status) {
        synchronized (FILE_LOCK) {
            ensureDataDirExists();
            String salt = generateSalt();
            String hashedPassword = hashPassword(pass, salt);
            try (BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(openPrivate(USERS_FILE, true), StandardCharsets.UTF_8)
            )) {
                writer.write(id + "," + salt + "," + hashedPassword + "," + role + "," + fullName + "," + status);
                writer.newLine();
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed saving user '" + id + "': " + e.getMessage());
            }
        }
    }

    private static String lookupEmployeeName(String targetId) {
        synchronized (FILE_LOCK) {
            return lookupEmployeeNameLocked(targetId);
        }
    }

    private static String lookupEmployeeNameLocked(String targetId) {
        if (targetId.toUpperCase().startsWith("DEPT-")) {
            String deptName = targetId.substring(5);
            if (!deptName.isEmpty()) {
                return deptName.substring(0, 1).toUpperCase() + deptName.substring(1).toLowerCase() + " Department";
            }
        }
        if (!Files.exists(USERS_FILE)) {
            return "Unknown ID";
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split(",");
                if (parts.length >= 5 && parts[0].equalsIgnoreCase(targetId)) {
                    return parts[4];
                }
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed looking up employee '" + targetId + "': " + e.getMessage());
        }
        return "Not Found";
    }

    /** True while this id is paused after too many failed sign-ins. */
    private static boolean isSignInPaused(String id) {
        SignInAttempts attempts = SIGN_IN_ATTEMPTS.get(id);
        if (attempts == null) {
            return false;
        }
        synchronized (attempts) {
            long now = System.currentTimeMillis();
            if (attempts.pausedUntil > now) {
                return true;
            }
            if (attempts.pausedUntil != 0) {
                // The pause is over; start counting again from zero.
                SIGN_IN_ATTEMPTS.remove(id);
            }
            return false;
        }
    }

    private static void recordFailedSignIn(String id) {
        SignInAttempts attempts = SIGN_IN_ATTEMPTS.computeIfAbsent(id, ignored -> new SignInAttempts());
        synchronized (attempts) {
            long now = System.currentTimeMillis();
            if (attempts.firstFailureAt == 0 || now - attempts.firstFailureAt > FAILED_SIGN_IN_WINDOW_MS) {
                attempts.failures = 0;
                attempts.firstFailureAt = now;
            }
            attempts.failures++;
            if (attempts.failures >= MAX_FAILED_SIGN_INS) {
                attempts.pausedUntil = now + SIGN_IN_PAUSE_MS;
                appendLog("SECURITY: Sign-in paused for '" + id + "' after " + attempts.failures
                        + " failed attempts");
            }
        }
    }

    private static void clearFailedSignIns(String id) {
        SIGN_IN_ATTEMPTS.remove(id);
    }

    private static String validateLogin(String id, String pass) {
        if (pass == null || pass.isEmpty() || id == null || id.isBlank()) {
            return null;
        }
        synchronized (FILE_LOCK) {
            if (!Files.exists(USERS_FILE)) {
                return null;
            }
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] parts = line.split(",");
                    if (parts.length >= 4 && parts[0].equalsIgnoreCase(id.trim())) {
                        byte[] expectedHash = parts[2].getBytes(StandardCharsets.UTF_8);
                        byte[] actualHash = hashPassword(pass, parts[1]).getBytes(StandardCharsets.UTF_8);
                        if (MessageDigest.isEqual(expectedHash, actualHash)) {
                            return parts[3];
                        }
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed reading users file during login: " + e.getMessage());
            }
            return null;
        }
    }

    /** Reads the status column of one account, treating an older row without one as active. */
    private static boolean isPendingAccountLocked(String id) {
        synchronized (FILE_LOCK) {
            for (String[] row : accountRowsLocked()) {
                if (row[0].equalsIgnoreCase(id)) {
                    return STATUS_PENDING.equalsIgnoreCase(row[1]);
                }
            }
            return false;
        }
    }

    /** True when this account has been offboarded and must never sign in again. */
    private static boolean isOffboardedAccountLocked(String id) {
        synchronized (FILE_LOCK) {
            for (String[] row : accountRowsLocked()) {
                if (row[0].equalsIgnoreCase(id)) {
                    return STATUS_OFFBOARDED.equalsIgnoreCase(row[1]);
                }
            }
            return false;
        }
    }

    /**
     * Takes away every shared password this account could open: the permission rows and the wrapped
     * keys behind them. Returns the site names so the administrator knows which passwords to change,
     * or null when the files could not be rewritten.
     */
    private static List<String> revokeEverySharedSiteLocked(String id) {
        synchronized (FILE_LOCK) {
            List<String> sites = new ArrayList<>();
            if (!Files.exists(PERMISSIONS_FILE)) {
                return sites;
            }
            Path tempFile = DATA_DIR.resolve("permissions_temp.txt");
            try (
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(new FileInputStream(PERMISSIONS_FILE.toFile()), StandardCharsets.UTF_8)
                    );
                    BufferedWriter writer = new BufferedWriter(
                            new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                    )
            ) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] p = line.split(",");
                    if (p.length >= 2 && p[0].equalsIgnoreCase(id)) {
                        if (!sites.contains(p[1].toLowerCase())) {
                            sites.add(p[1].toLowerCase());
                        }
                    } else {
                        writer.write(line);
                        writer.newLine();
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed reading sharing while offboarding: " + e.getMessage());
                deleteQuietly(tempFile);
                return null;
            }
            if (!sites.isEmpty()) {
                try {
                    Files.move(tempFile, PERMISSIONS_FILE, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException e) {
                    appendLogLocked("ERROR: Failed updating sharing while offboarding: " + e.getMessage());
                    deleteQuietly(tempFile);
                    return null;
                }
            } else {
                deleteQuietly(tempFile);
            }
            for (String site : sites) {
                removeRowLogic(COMPANY_KEYS_FILE, site + "," + id);
            }
            Collections.sort(sites);
            return sites;
        }
    }

    /** Every account that is waiting for approval, as {id, full name}. */
    private static List<String[]> pendingAccountsLocked() {
        synchronized (FILE_LOCK) {
            List<String[]> waiting = new ArrayList<>();
            for (String[] row : accountRowsLocked()) {
                if (STATUS_PENDING.equalsIgnoreCase(row[1])) {
                    waiting.add(new String[]{row[0], row[2]});
                }
            }
            return waiting;
        }
    }

    /** {id, status, full name} for every account row, oldest first. */
    private static List<String[]> accountRowsLocked() {
        List<String[]> rows = new ArrayList<>();
        if (!Files.exists(USERS_FILE)) {
            return rows;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split(",", -1);
                if (parts.length < 4) {
                    continue;
                }
                String status = parts.length >= 6 && !parts[5].isBlank() ? parts[5].trim() : STATUS_ACTIVE;
                String name = parts.length >= 5 ? parts[4] : "Unknown User";
                String role = parts[3].trim().toUpperCase();
                rows.add(new String[]{parts[0], status, name, role});
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed reading the account list: " + e.getMessage());
        }
        return rows;
    }

    private static boolean isLockedAccountLocked(String id) {
        synchronized (FILE_LOCK) {
            for (String[] row : accountRowsLocked()) {
                if (row[0].equalsIgnoreCase(id)) {
                    return STATUS_LOCKED.equalsIgnoreCase(row[1]);
                }
            }
            return false;
        }
    }

    /** True when at least one administrator other than this one can still sign in. */
    private static boolean hasOtherActiveAdminLocked(String excludingId) {
        for (String[] row : accountRowsLocked()) {
            if (!row[0].equalsIgnoreCase(excludingId)
                    && "ADMIN".equalsIgnoreCase(row[3])
                    && STATUS_ACTIVE.equalsIgnoreCase(row[1])) {
                return true;
            }
        }
        return false;
    }

    /** {id, status, full name, role} for one account, or null when there is no such account. */
    private static String[] findAccountLocked(String id) {
        synchronized (FILE_LOCK) {
            for (String[] row : accountRowsLocked()) {
                if (row[0].equalsIgnoreCase(id)) {
                    return row;
                }
            }
            return null;
        }
    }

    /** Rewrites one account's status, leaving every other row exactly as it was. */
    private static boolean setAccountStatusLocked(String id, String status) {
        synchronized (FILE_LOCK) {
            return rewriteAccountsLocked((line, parts) -> {
                if (parts.length >= 4 && parts[0].equalsIgnoreCase(id)) {
                    String salt = parts[1];
                    String hash = parts[2];
                    String role = parts[3];
                    String name = parts.length >= 5 ? parts[4] : "Unknown User";
                    return id + "," + salt + "," + hash + "," + role + "," + name + "," + status;
                }
                return line;
            });
        }
    }

    /** Drops one account row. Used to reject a sign-up. */
    private static boolean deleteAccountLocked(String id) {
        synchronized (FILE_LOCK) {
            return rewriteAccountsLocked((line, parts) -> {
                if (parts.length >= 4 && parts[0].equalsIgnoreCase(id)) {
                    return null;
                }
                return line;
            });
        }
    }

    private interface AccountRowChange {
        /** @return the replacement line, or null to drop the row */
        String apply(String line, String[] parts);
    }

    private static boolean rewriteAccountsLocked(AccountRowChange change) {
        if (!Files.exists(USERS_FILE)) {
            return false;
        }
        Path tempFile = DATA_DIR.resolve("users_temp.txt");
        boolean changed = false;
        try (
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
                );
                BufferedWriter writer = new BufferedWriter(
                        new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                )
        ) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split(",", -1);
                String replacement = change.apply(line, parts);
                if (replacement == null) {
                    changed = true;
                    continue;
                }
                if (!replacement.equals(line)) {
                    changed = true;
                }
                writer.write(replacement);
                writer.newLine();
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed rewriting the account list: " + e.getMessage());
            deleteQuietly(tempFile);
            return false;
        }
        if (!changed) {
            deleteQuietly(tempFile);
            return false;
        }
        try {
            Files.move(tempFile, USERS_FILE, StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed replacing the account list: " + e.getMessage());
            deleteQuietly(tempFile);
            return false;
        }
    }

    private static boolean updateUserPassword(String id, String newPass) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(USERS_FILE)) {
                return false;
            }
            Path tempFile = DATA_DIR.resolve("users_temp.txt");
            boolean updated = false;
            try (
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(new FileInputStream(USERS_FILE.toFile()), StandardCharsets.UTF_8)
                    );
                    BufferedWriter writer = new BufferedWriter(
                            new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                    )
            ) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] parts = line.split(",");
                    if (parts.length >= 4 && parts[0].equalsIgnoreCase(id)) {
                        String salt = generateSalt();
                        String hash = hashPassword(newPass, salt);
                        String name = parts.length >= 5 ? parts[4] : "Unknown User";
                        writer.write(id + "," + salt + "," + hash + "," + parts[3] + "," + name);
                        updated = true;
                    } else {
                        writer.write(line);
                    }
                    writer.newLine();
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed updating password for '" + id + "': " + e.getMessage());
                deleteQuietly(tempFile);
                return false;
            }
            if (updated) {
                try {
                    Files.move(tempFile, USERS_FILE, StandardCopyOption.REPLACE_EXISTING);
                    return true;
                } catch (IOException e) {
                    appendLogLocked("ERROR: Failed replacing users file: " + e.getMessage());
                    deleteQuietly(tempFile);
                    return false;
                }
            }
            deleteQuietly(tempFile);
            return false;
        }
    }

    private static String getAllPersonalData(String id) {
        synchronized (FILE_LOCK) {
            StringBuilder sb = new StringBuilder();
            if (!Files.exists(PERSONAL_VAULT)) {
                return "";
            }
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(new FileInputStream(PERSONAL_VAULT.toFile()), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.toUpperCase().startsWith(id.toUpperCase() + ",")) {
                        String[] p = line.split(",");
                        if (p.length >= 4) {
                            sb.append(p[1]).append(";").append(p[2]).append(";").append(p[3]).append(";;");
                        }
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed reading personal vault for '" + id + "': " + e.getMessage());
            }
            return sb.toString();
        }
    }

    private static String getVaultStats(String id, boolean admin) {
        synchronized (FILE_LOCK) {
            int personalCount = 0;
            int sharedCount = 0;
            if (Files.exists(PERSONAL_VAULT)) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(new FileInputStream(PERSONAL_VAULT.toFile()), StandardCharsets.UTF_8)
                )) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        if (line.toUpperCase().startsWith(id.toUpperCase() + ",")) {
                            personalCount++;
                        }
                    }
                } catch (IOException e) {
                    appendLogLocked("ERROR: Failed counting personal stats: " + e.getMessage());
                }
            }
            if (Files.exists(COMPANY_VAULT)) {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(new FileInputStream(COMPANY_VAULT.toFile()), StandardCharsets.UTF_8)
                )) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        String[] parts = line.split(",");
                        if (parts.length > 0 && !parts[0].isBlank()) {
                            if (admin || hasPermissionLocked(id, parts[0])) {
                                sharedCount++;
                            }
                        }
                    }
                } catch (IOException e) {
                    appendLogLocked("ERROR: Failed counting shared stats: " + e.getMessage());
                }
            }
            return personalCount + "," + sharedCount;
        }
    }

    /**
     * True when the shared company vault file holds at least one non-blank row.
     * Company entries are encrypted with a key derived from an employee's password, so a
     * password change can make them permanently unreadable. A company file that exists but
     * cannot be read is treated as holding entries (fail closed).
     */
    private static void saveToPersonalVault(String id, String web, String u, String p) {
        saveToFileLogic(PERSONAL_VAULT, id + "," + web, id + "," + web + "," + u + "," + p);
    }

    private static String getFromPersonalVault(String id, String web) {
        return getFromFileLogic(PERSONAL_VAULT, id + "," + web, 2, 3);
    }

    private static void saveToCompanyVault(String web, String u, String p) {
        saveToFileLogic(COMPANY_VAULT, web, web + "," + u + "," + p);
    }

    private static void grantAccess(String id, String web) {
        synchronized (FILE_LOCK) {
            if (hasPermissionLocked(id, web)) {
                return;
            }
            ensureDataDirExists();
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            try (BufferedWriter writer = new BufferedWriter(
                    new OutputStreamWriter(openPrivate(PERMISSIONS_FILE, true), StandardCharsets.UTF_8)
            )) {
                writer.write(id + "," + web + "," + timestamp);
                writer.newLine();
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed granting access for '" + id + "' on '" + web + "': " + e.getMessage());
            }
        }
    }

    private static boolean revokeAccess(String id, String web) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(PERMISSIONS_FILE)) {
                return false;
            }
            Path tempFile = DATA_DIR.resolve("permissions_temp.txt");
            boolean found = false;
            try (
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(new FileInputStream(PERMISSIONS_FILE.toFile()), StandardCharsets.UTF_8)
                    );
                    BufferedWriter writer = new BufferedWriter(
                            new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                    )
            ) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] p = line.split(",");
                    if (p.length >= 2 && p[0].equalsIgnoreCase(id) && p[1].equalsIgnoreCase(web)) {
                        found = true;
                    } else {
                        writer.write(line);
                        writer.newLine();
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed revoking access: " + e.getMessage());
                deleteQuietly(tempFile);
                return false;
            }
            if (found) {
                try {
                    Files.move(tempFile, PERMISSIONS_FILE, StandardCopyOption.REPLACE_EXISTING);
                    return true;
                } catch (IOException e) {
                    appendLogLocked("ERROR: Failed updating permissions file: " + e.getMessage());
                    deleteQuietly(tempFile);
                    return false;
                }
            }
            deleteQuietly(tempFile);
            return false;
        }
    }

    /** Deletes every row of a file whose leading fields match the given prefix. */
    private static boolean removeRowLogic(Path targetFile, String matchPrefix) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(targetFile) || !Files.isRegularFile(targetFile)) {
                return false;
            }
            Path tempFile = DATA_DIR.resolve(targetFile.getFileName().toString() + "_remove.txt");
            boolean found = false;
            String prefix = matchPrefix.toLowerCase() + ",";
            try (
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(new FileInputStream(targetFile.toFile()), StandardCharsets.UTF_8)
                    );
                    BufferedWriter writer = new BufferedWriter(
                            new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                    )
            ) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.toLowerCase().startsWith(prefix)) {
                        found = true;
                    } else {
                        writer.write(line);
                        writer.newLine();
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed removing a row from " + targetFile.getFileName() + ": " + e.getMessage());
                deleteQuietly(tempFile);
                return false;
            }
            if (found) {
                try {
                    Files.move(tempFile, targetFile, StandardCopyOption.REPLACE_EXISTING);
                    return true;
                } catch (IOException e) {
                    appendLogLocked("ERROR: Failed rewriting " + targetFile.getFileName() + ": " + e.getMessage());
                    deleteQuietly(tempFile);
                    return false;
                }
            }
            deleteQuietly(tempFile);
            return false;
        }
    }

    private static boolean hasPermission(String id, String web) {
        synchronized (FILE_LOCK) {
            return hasPermissionLocked(id, web);
        }
    }

    private static boolean hasPermissionLocked(String id, String web) {
        if (!Files.exists(PERMISSIONS_FILE)) {
            return false;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(PERMISSIONS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] p = line.split(",");
                if (p.length >= 2 && p[0].equalsIgnoreCase(id) && p[1].equalsIgnoreCase(web)) {
                    return true;
                }
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed checking permissions: " + e.getMessage());
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Shared company vault: account key material, entry keys and grants
    // ------------------------------------------------------------------

    /**
     * The directory this server keeps its data in. Exposed so tests can use a throwaway location
     * and assert on what actually reached the disk.
     */
    public static Path getDataDirectory() {
        return DATA_DIR;
    }

    private static boolean isValidBase64Field(String input, int maxLength) {
        if (input == null || input.isEmpty() || input.length() > maxLength) {
            return false;
        }
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            boolean allowed = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '+' || c == '/' || c == '=';
            if (!allowed) {
                return false;
            }
        }
        return true;
    }

    /** One account's public key plus its private key in a form only the owner can open. */
    private static final class AccountKeyRow {
        private final String salt;
        private final String publicKey;
        private final String wrappedPrivateKey;
        /** The personal vault key, protected by the login password. Null on an older row. */
        private final String wrappedPersonalVaultKey;

        private AccountKeyRow(String salt, String publicKey, String wrappedPrivateKey,
                              String wrappedPersonalVaultKey) {
            this.salt = salt;
            this.publicKey = publicKey;
            this.wrappedPrivateKey = wrappedPrivateKey;
            this.wrappedPersonalVaultKey = wrappedPersonalVaultKey;
        }
    }

    /** A company vault row: either a legacy author-only row or a shared row with a data key. */
    private static final class CompanyRow {
        private final String website;
        private final String encUser;
        private final String encPass;
        private final boolean v2;
        private final String authorId;

        private CompanyRow(String website, String encUser, String encPass, boolean v2, String authorId) {
            this.website = website;
            this.encUser = encUser;
            this.encPass = encPass;
            this.v2 = v2;
            this.authorId = authorId;
        }

        private boolean isV2() {
            return v2;
        }
    }

    private static CompanyRow parseCompanyRow(String line) {
        if (line == null || line.isBlank()) {
            return null;
        }
        String[] p = line.split(",", -1);
        if (p.length >= 5 && COMPANY_ROW_FORMAT_V2.equals(p[3].trim()) && !p[4].isBlank()) {
            return new CompanyRow(p[0].trim().toLowerCase(), p[1], p[2], true, p[4].trim().toUpperCase());
        }
        if (p.length >= 3 && !p[0].isBlank()) {
            return new CompanyRow(p[0].trim().toLowerCase(), p[1], p[2], false, null);
        }
        return null;
    }

    private static CompanyRow readCompanyRowLocked(String website) {
        if (!Files.exists(COMPANY_VAULT)) {
            return null;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(COMPANY_VAULT.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                CompanyRow row = parseCompanyRow(line);
                if (row != null && row.website.equalsIgnoreCase(website)) {
                    return row;
                }
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed reading a shared entry: " + e.getMessage());
        }
        return null;
    }

    private static AccountKeyRow readAccountKeyLocked(String userId) {
        if (userId == null || userId.isBlank() || !Files.exists(USER_KEYS_FILE)) {
            return null;
        }
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(USER_KEYS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] p = line.split(",", -1);
                if (p.length >= 4 && p[0].equalsIgnoreCase(userId)) {
                    String wrappedVaultKey = p.length >= 5 && !p[4].isBlank() ? p[4].trim() : null;
                    return new AccountKeyRow(p[1].trim(), p[2].trim(), p[3].trim(), wrappedVaultKey);
                }
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed reading account key material: " + e.getMessage());
        }
        return null;
    }

    private static AccountKeyRow readAccountKey(String userId) {
        synchronized (FILE_LOCK) {
            return readAccountKeyLocked(userId);
        }
    }

    private static boolean writeAccountKey(String userId, String salt, String publicKey, String wrappedPrivateKey) {
        return writeAccountKey(userId, salt, publicKey, wrappedPrivateKey, null);
    }

    private static boolean writeAccountKey(String userId, String salt, String publicKey, String wrappedPrivateKey,
                                           String wrappedPersonalVaultKey) {
        String row = userId + "," + salt + "," + publicKey + "," + wrappedPrivateKey
                + (wrappedPersonalVaultKey == null || wrappedPersonalVaultKey.isBlank()
                ? "" : "," + wrappedPersonalVaultKey);
        return saveToFileLogic(USER_KEYS_FILE, userId, row);
    }

    private static boolean removeAccountKey(String userId) {
        return removeRowLogic(USER_KEYS_FILE, userId);
    }

    private static String readWrappedKeyLocked(String website, String userId) {
        if (!Files.exists(COMPANY_KEYS_FILE)) {
            return null;
        }
        String prefix = website + "," + userId;
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(new FileInputStream(COMPANY_KEYS_FILE.toFile()), StandardCharsets.UTF_8)
        )) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.toLowerCase().startsWith(prefix.toLowerCase() + ",")) {
                    String[] p = line.split(",", -1);
                    if (p.length >= 3 && !p[2].isBlank()) {
                        return p[2].trim();
                    }
                }
            }
        } catch (IOException e) {
            appendLogLocked("ERROR: Failed reading a shared entry key: " + e.getMessage());
        }
        return null;
    }

    private static String describeCompanyEntry(String callerId, String website) {
        synchronized (FILE_LOCK) {
            CompanyRow row = readCompanyRowLocked(website);
            if (row == null) {
                return "NOT_FOUND";
            }
            if (!row.isV2()) {
                return "FOUND," + row.encUser + "," + row.encPass + ",legacy";
            }
            String wrapped = readWrappedKeyLocked(website, callerId);
            return "FOUND," + row.encUser + "," + row.encPass + "," + COMPANY_ROW_FORMAT_V2 + ","
                    + (wrapped == null ? "" : wrapped);
        }
    }

    private static String saveSharedEntry(String authorId, String website, String encUser, String encPass,
                                          String wrappedKeyForAuthor) {
        synchronized (FILE_LOCK) {
            if (readAccountKeyLocked(authorId) == null) {
                return "FAILED,NO_ACCOUNT_KEY";
            }
            CompanyRow existing = readCompanyRowLocked(website);
            if (existing != null) {
                return existing.isV2() ? "FAILED,ENTRY_EXISTS" : "FAILED,LEGACY_ENTRY";
            }
            String keyPrefix = website + "," + authorId;
            if (!saveToFileLogic(COMPANY_KEYS_FILE, keyPrefix, keyPrefix + "," + wrappedKeyForAuthor)) {
                return "FAILED,KEY_STORE_ERROR";
            }
            String row = website + "," + encUser + "," + encPass + "," + COMPANY_ROW_FORMAT_V2 + "," + authorId;
            if (!saveToFileLogic(COMPANY_VAULT, website, row)) {
                removeRowLogic(COMPANY_KEYS_FILE, keyPrefix);
                return "FAILED,STORE_ERROR";
            }
            appendLog("COMPANY VAULT: " + authorId + " saved a shared entry for " + website);
            return "SUCCESS";
        }
    }

    private static String updateSharedEntry(String callerId, boolean admin, String website, String encUser,
                                            String encPass) {
        synchronized (FILE_LOCK) {
            CompanyRow existing = readCompanyRowLocked(website);
            if (existing == null) {
                return "NOT_FOUND";
            }
            if (!existing.isV2()) {
                return "FAILED,LEGACY_ENTRY";
            }
            boolean isAuthor = callerId.equalsIgnoreCase(existing.authorId);
            boolean holdsEntryKey = readWrappedKeyLocked(website, callerId) != null;
            if (!isAuthor && !(admin && holdsEntryKey)) {
                appendLog("SECURITY: Shared entry update refused for " + callerId + " on " + website);
                return "FAILED,NOT_ALLOWED";
            }
            if (!holdsEntryKey) {
                return "FAILED,NO_ENTRY_KEY";
            }
            String row = website + "," + encUser + "," + encPass + "," + COMPANY_ROW_FORMAT_V2 + "," + existing.authorId;
            if (!saveToFileLogic(COMPANY_VAULT, website, row)) {
                return "FAILED,STORE_ERROR";
            }
            appendLog("COMPANY VAULT: " + callerId + " updated the shared entry for " + website);
            return "SUCCESS";
        }
    }

    private static String grantAccessWithKey(String adminId, String empId, String website, String wrappedKey) {
        synchronized (FILE_LOCK) {
            if (!userExistsLocked(empId)) {
                return "FAILED,UNKNOWN_EMPLOYEE";
            }
            if (readAccountKeyLocked(empId) == null) {
                return "FAILED,NO_RECIPIENT_KEY";
            }
            CompanyRow entry = readCompanyRowLocked(website);
            if (entry == null) {
                return "FAILED,NO_ENTRY";
            }
            if (!entry.isV2()) {
                return "FAILED,LEGACY_ENTRY";
            }
            String keyPrefix = website + "," + empId;
            if (!saveToFileLogic(COMPANY_KEYS_FILE, keyPrefix, keyPrefix + "," + wrappedKey)) {
                return "FAILED,KEY_STORE_ERROR";
            }
            grantAccess(empId, website);
            appendLog("ADMIN ACTION: " + adminId + " shared " + website + " with " + empId);
            return "SUCCESS,Access granted.";
        }
    }

    /**
     * Removes the permission row and the wrapped entry key together, so a revoked employee has
     * nothing left to unwrap. Revocation stops future fetches only: anything already seen stays seen.
     */
    private static boolean revokeAccessAndKey(String empId, String website) {
        synchronized (FILE_LOCK) {
            boolean keyRemoved = removeRowLogic(COMPANY_KEYS_FILE, website + "," + empId);
            boolean permissionRemoved = revokeAccess(empId, website);
            if (permissionRemoved) {
                appendLog("ADMIN ACTION: Access to " + website + " revoked for " + empId + " (future fetches only)");
            }
            return keyRemoved || permissionRemoved;
        }
    }

    /**
     * Removes every row whose field at the given position matches the value, and returns how many
     * rows went. Used to clean up the rows that hang off a deleted shared entry.
     */
    private static int removeRowsMatchingField(Path targetFile, int fieldIndex, String value) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(targetFile) || !Files.isRegularFile(targetFile)) {
                return 0;
            }
            Path tempFile = DATA_DIR.resolve(targetFile.getFileName().toString() + "_purge.txt");
            int removed = 0;
            try (
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(new FileInputStream(targetFile.toFile()), StandardCharsets.UTF_8)
                    );
                    BufferedWriter writer = new BufferedWriter(
                            new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                    )
            ) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] fields = line.split(",");
                    if (fields.length > fieldIndex && fields[fieldIndex].trim().equalsIgnoreCase(value)) {
                        removed++;
                    } else {
                        writer.write(line);
                        writer.newLine();
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed cleaning up " + targetFile.getFileName() + ": " + e.getMessage());
                deleteQuietly(tempFile);
                return 0;
            }
            if (removed == 0) {
                deleteQuietly(tempFile);
                return 0;
            }
            try {
                Files.move(tempFile, targetFile, StandardCopyOption.REPLACE_EXISTING);
                return removed;
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed rewriting " + targetFile.getFileName() + ": " + e.getMessage());
                deleteQuietly(tempFile);
                return 0;
            }
        }
    }

    /**
     * Deletes a shared entry together with everything that hung off it: the wrapped entry key of
     * every person who could open it, and every access row that named it. Only the person who
     * saved the entry, or an administrator, may do this.
     */
    private static String deleteSharedEntry(String callerId, boolean admin, String website) {
        synchronized (FILE_LOCK) {
            CompanyRow existing = readCompanyRowLocked(website);
            if (existing == null) {
                return "NOT_FOUND,No shared password for that website.";
            }
            boolean isAuthor = existing.isV2() && callerId.equalsIgnoreCase(existing.authorId);
            if (!isAuthor && !admin) {
                appendLog("SECURITY: Shared entry delete refused for " + callerId + " on " + website);
                return "FAILED,NOT_ALLOWED";
            }
            if (!removeRowLogic(COMPANY_VAULT, website)) {
                return "FAILED,STORE_ERROR";
            }
            int keyRows = removeRowsMatchingField(COMPANY_KEYS_FILE, 0, website);
            int accessRows = removeRowsMatchingField(PERMISSIONS_FILE, 1, website);
            appendLog("COMPANY VAULT: " + callerId + " deleted the shared entry for " + website
                    + " (" + keyRows + " key row(s) and " + accessRows + " access row(s) removed)");
            return "SUCCESS,Shared password deleted.";
        }
    }

    private static String changePasswordAndKeyWrap(String callerId, String oldPassword, String newPassword,
                                                   String rewrappedKey, String rewrappedVaultKey) {
        synchronized (FILE_LOCK) {
            AccountKeyRow current = readAccountKeyLocked(callerId);
            if (!updateUserPassword(callerId, newPassword)) {
                return "FAILED";
            }
            // Recorded for every account, whether or not it has key material to re-protect.
            appendLog("SECURITY: Password changed for " + callerId);
            if (current != null && !rewrappedKey.isEmpty()) {
                String vaultKeyBlob = rewrappedVaultKey == null || rewrappedVaultKey.isEmpty()
                        ? current.wrappedPersonalVaultKey : rewrappedVaultKey;
                if (!writeAccountKey(callerId, current.salt, current.publicKey, rewrappedKey, vaultKeyBlob)) {
                    boolean rolledBack = updateUserPassword(callerId, oldPassword);
                    appendLog(rolledBack
                            ? "ERROR: Password change rolled back because account key material could not be updated."
                            : "CRITICAL: Password changed but account key material could not be updated or rolled back.");
                    return "FAILED";
                }
                appendLog("SYSTEM: Account key material re-protected after a password change for " + callerId);
            } else if (current != null) {
                // No re-wrapped key was supplied, so the stored private key can never be opened again.
                removeAccountKey(callerId);
                appendLog("SYSTEM: Stale account key material removed after a password change for " + callerId);
            }
            return "SUCCESS";
        }
    }

    /** Replaces the row whose leading fields match, or appends it when it does not exist yet. */
    private static boolean saveToFileLogic(Path targetFile, String matchPrefix, String fullRow) {
        synchronized (FILE_LOCK) {
            ensureDataDirExists();
            createBackup(targetFile);
            Path tempFile = DATA_DIR.resolve(targetFile.getFileName().toString() + "_temp.txt");
            boolean updated = false;
            try (
                    BufferedReader reader = new BufferedReader(
                            Files.exists(targetFile)
                                    ? new InputStreamReader(new FileInputStream(targetFile.toFile()), StandardCharsets.UTF_8)
                                    : new StringReader("")
                    );
                    BufferedWriter writer = new BufferedWriter(
                            new OutputStreamWriter(openPrivate(tempFile, false), StandardCharsets.UTF_8)
                    )
            ) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.toLowerCase().startsWith(matchPrefix.toLowerCase() + ",")) {
                        writer.write(fullRow);
                        updated = true;
                    } else {
                        writer.write(line);
                    }
                    writer.newLine();
                }
                if (!updated) {
                    writer.write(fullRow);
                    writer.newLine();
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed writing vault file '" + targetFile.getFileName() + "': " + e.getMessage());
                deleteQuietly(tempFile);
                return false;
            }
            try {
                Files.move(tempFile, targetFile, StandardCopyOption.REPLACE_EXISTING);
                return true;
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed replacing vault file '" + targetFile.getFileName() + "': " + e.getMessage());
                deleteQuietly(tempFile);
                return false;
            }
        }
    }

    private static String getFromFileLogic(Path targetFile, String matchPrefix, int uIdx, int pIdx) {
        synchronized (FILE_LOCK) {
            if (!Files.exists(targetFile)) {
                return null;
            }
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(new FileInputStream(targetFile.toFile()), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.toLowerCase().startsWith(matchPrefix.toLowerCase() + ",")) {
                        String[] p = line.split(",");
                        if (p.length > Math.max(uIdx, pIdx)) {
                            return p[uIdx] + "," + p[pIdx];
                        }
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed reading vault file '" + targetFile.getFileName() + "': " + e.getMessage());
            }
            return null;
        }
    }

    private static String getSearchSuggestions(String id, boolean admin, String space, String query) {
        synchronized (FILE_LOCK) {
            List<String> list = new ArrayList<>();
            Path targetFile = "PERSONAL".equals(space) ? PERSONAL_VAULT : COMPANY_VAULT;
            if (!Files.exists(targetFile)) {
                return "";
            }
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(new FileInputStream(targetFile.toFile()), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] p = line.split(",");
                    if ("PERSONAL".equals(space)) {
                        if (p.length < 4 || !p[0].equalsIgnoreCase(id)) {
                            continue;
                        }
                        String website = p[1];
                        if (website.isEmpty() || !website.toLowerCase().startsWith(query.toLowerCase())) {
                            continue;
                        }
                        if (!list.contains(website)) {
                            list.add(website);
                        }
                    } else {
                        String website = p.length > 0 ? p[0] : "";
                        if (website.isEmpty() || !website.toLowerCase().startsWith(query.toLowerCase())) {
                            continue;
                        }
                        if (!admin && !hasPermissionLocked(id, website)) {
                            continue;
                        }
                        if (!list.contains(website)) {
                            list.add(website);
                        }
                    }
                }
            } catch (IOException e) {
                appendLogLocked("ERROR: Failed building search suggestions: " + e.getMessage());
            }
            return String.join(";", list);
        }
    }

    private static String getAuditLogs() {
        synchronized (FILE_LOCK) {
            if (!Files.exists(AUDIT_LOG_FILE)) {
                return "No logs recorded yet.";
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(new FileInputStream(AUDIT_LOG_FILE.toFile()), StandardCharsets.UTF_8)
            )) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append(";;");
                }
            } catch (IOException e) {
                return "Failed to read audit log: " + e.getMessage();
            }
            return sb.toString();
        }
    }

    private static String generateSalt() {
        byte[] s = new byte[16];
        SECURE_RANDOM.nextBytes(s);
        return Base64.getEncoder().encodeToString(s);
    }

    private static String hashPassword(String pass, String salt) {
        try {
            byte[] s = Base64.getDecoder().decode(salt);
            KeySpec spec = new PBEKeySpec(pass.toCharArray(), s, HASH_ITERATIONS, KEY_LENGTH);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return Base64.getEncoder().encodeToString(factory.generateSecret(spec).getEncoded());
        } catch (Exception e) {
            throw new IllegalStateException("Password hashing failed", e);
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best-effort temp file cleanup
        }
    }
}