package vault.core;

/**
 * The one place where a typed employee ID becomes the stored {@code EMP-####} form.
 *
 * <p>Employees type four digits. The canonical account id keeps its prefix and its leading zeros,
 * so "0042" becomes "EMP-0042". Nothing else is accepted: an already prefixed id, the wrong
 * number of digits, letters, and digits from other scripts are all refused here.
 */
public final class EmployeeId {

    private EmployeeId() {
    }

    /**
     * Trims surrounding spaces and converts exactly four ASCII digits into the canonical id.
     *
     * @throws IllegalArgumentException when the trimmed input is not exactly four ASCII digits
     */
    public static String fromFourDigits(String rawInput) {
        if (rawInput == null) {
            throw new IllegalArgumentException("Employee ID must be 4 digits.");
        }
        String trimmed = rawInput.trim();
        if (!isFourAsciiDigits(trimmed)) {
            throw new IllegalArgumentException("Employee ID must be exactly 4 digits (0-9).");
        }
        return "EMP-" + trimmed;
    }

    private static boolean isFourAsciiDigits(String value) {
        if (value.length() != 4) {
            return false;
        }
        for (int i = 0; i < 4; i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
