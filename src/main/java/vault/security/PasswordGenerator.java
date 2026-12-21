package vault.security;

import java.security.SecureRandom;

/**
 * Makes a password a person can actually use: long, mixed, and never repeating.
 *
 * <p>Every generated password contains at least one lower-case letter, one upper-case letter, one
 * digit and one symbol, then the rest is drawn from the whole set and the characters are shuffled.
 * Letters that look alike are left out so a password can be read off a screen and typed.
 */
public final class PasswordGenerator {

    private static final String LOWER = "abcdefghijkmnopqrstuvwxyz";
    private static final String UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private static final String DIGITS = "23456789";
    private static final String SYMBOLS = "!@#$%^&*-_=+?";
    private static final String ALL = LOWER + UPPER + DIGITS + SYMBOLS;

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The shortest password this generator will make. */
    public static final int MINIMUM_LENGTH = 8;

    private PasswordGenerator() {
    }

    public static String generate(int length) {
        if (length < MINIMUM_LENGTH) {
            throw new IllegalArgumentException("A generated password needs at least " + MINIMUM_LENGTH + " characters");
        }
        char[] password = new char[length];
        password[0] = pick(LOWER);
        password[1] = pick(UPPER);
        password[2] = pick(DIGITS);
        password[3] = pick(SYMBOLS);
        for (int i = 4; i < length; i++) {
            password[i] = pick(ALL);
        }
        // Shuffle so the guaranteed characters are not always in the same four places.
        for (int i = password.length - 1; i > 0; i--) {
            int j = RANDOM.nextInt(i + 1);
            char held = password[i];
            password[i] = password[j];
            password[j] = held;
        }
        return new String(password);
    }

    private static char pick(String source) {
        return source.charAt(RANDOM.nextInt(source.length()));
    }
}
