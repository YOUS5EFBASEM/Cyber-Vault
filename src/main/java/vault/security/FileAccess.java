package vault.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Keeps the vault's own files to the account that runs the server.
 *
 * <p>On Windows that means an access list with a single entry for the owner, marked so new files in
 * the folder inherit it. Everywhere else it means owner read and write only ({@code rw-------}), and
 * owner-only for folders. Nothing here throws: if the platform refuses, the server carries on and
 * says so in the log rather than failing to start.
 */
public final class FileAccess {

    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");

    private FileAccess() {
    }

    /** Owner-only access to one file, or to a folder and everything created inside it later. */
    public static void lockDown(Path path) {
        if (path == null || !Files.exists(path)) {
            return;
        }
        try {
            if (isWindows()) {
                lockDownOnWindows(path);
            } else {
                Files.setPosixFilePermissions(path,
                        Files.isDirectory(path) ? DIRECTORY_PERMISSIONS : FILE_PERMISSIONS);
            }
        } catch (IOException | UnsupportedOperationException e) {
            System.err.println("[FileAccess] Could not restrict access to " + path + ": " + e.getMessage());
        }
    }

    /** Owner-only access to a folder and to every file already inside it. */
    public static void lockDownTree(Path directory) {
        if (directory == null || !Files.isDirectory(directory)) {
            return;
        }
        lockDown(directory);
        try (var entries = Files.list(directory)) {
            entries.forEach(FileAccess::lockDown);
        } catch (IOException e) {
            System.err.println("[FileAccess] Could not read " + directory + ": " + e.getMessage());
        }
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }

    private static void lockDownOnWindows(Path path) throws IOException {
        AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class);
        if (view == null) {
            return;
        }
        UserPrincipal owner = Files.getOwner(path);
        EnumSet<AclEntryPermission> permissions = EnumSet.allOf(AclEntryPermission.class);

        if (Files.isDirectory(path)) {
            // The folder itself, plus everything created inside it from now on.
            AclEntry here = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(permissions)
                    .build();
            AclEntry inherited = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(permissions)
                    .setFlags(EnumSet.of(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT))
                    .build();
            view.setAcl(List.of(here, inherited));
        } else {
            AclEntry here = AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(owner)
                    .setPermissions(permissions)
                    .build();
            view.setAcl(List.of(here));
        }
    }
}
