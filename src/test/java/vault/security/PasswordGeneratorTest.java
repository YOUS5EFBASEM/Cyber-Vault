package vault.security;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The generated password is long enough, mixed enough, and different every time. */
class PasswordGeneratorTest {

    @Test
    void thePasswordIsExactlyTheLengthAskedFor() {
        for (int length : new int[]{8, 12, 16, 20, 24, 32}) {
            assertEquals(length, PasswordGenerator.generate(length).length());
        }
    }

    @Test
    void everyPasswordHasLettersDigitsAndASymbol() {
        for (int i = 0; i < 50; i++) {
            String password = PasswordGenerator.generate(12);
            assertTrue(password.chars().anyMatch(Character::isLowerCase), password);
            assertTrue(password.chars().anyMatch(Character::isUpperCase), password);
            assertTrue(password.chars().anyMatch(Character::isDigit), password);
            assertTrue(password.chars().anyMatch(c -> "!@#$%^&*-_=+?".indexOf(c) >= 0), password);
        }
    }

    @Test
    void noTwoPasswordsAreTheSame() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            assertTrue(seen.add(PasswordGenerator.generate(16)), "a generated password repeated");
        }
    }

    @Test
    void itRefusesToMakeSomethingTooShort() {
        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generate(7));
        assertNotEquals("", PasswordGenerator.generate(8));
    }
}
