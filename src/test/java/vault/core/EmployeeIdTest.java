package vault.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Four digits in, canonical {@code EMP-####} out, and nothing else accepted.
 */
class EmployeeIdTest {

    @Test
    void fourDigitsBecomeTheCanonicalId() {
        assertEquals("EMP-3142", EmployeeId.fromFourDigits("3142"));
        assertEquals("EMP-9999", EmployeeId.fromFourDigits("9999"));
        assertEquals("EMP-1000", EmployeeId.fromFourDigits("1000"));
    }

    @Test
    void leadingZerosAreKept() {
        assertEquals("EMP-0042", EmployeeId.fromFourDigits("0042"));
        assertEquals("EMP-0000", EmployeeId.fromFourDigits("0000"));
        assertEquals("EMP-0007", EmployeeId.fromFourDigits("0007"));
    }

    @Test
    void surroundingSpacesAreIgnored() {
        assertEquals("EMP-3142", EmployeeId.fromFourDigits("  3142 "));
        assertEquals("EMP-0042", EmployeeId.fromFourDigits("\t0042\n"));
    }

    @Test
    void anAlreadyPrefixedIdIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("EMP-3142"));
    }

    @Test
    void tooFewDigitsAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("314"));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("31"));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("3"));
    }

    @Test
    void tooManyDigitsAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("31423"));
    }

    @Test
    void lettersAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("31a2"));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("abcd"));
    }

    @Test
    void emptyAndBlankInputAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits(""));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("   "));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits(null));
    }

    @Test
    void digitsFromOtherScriptsAreRefused() {
        // Arabic-Indic and full-width digits look like numbers but are not ASCII digits.
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("\u0663\u0661\u0664\u0662"));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("\uFF13\uFF11\uFF14\uFF12"));
    }

    @Test
    void signsAndPunctuationAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("+314"));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("3 42"));
        assertThrows(IllegalArgumentException.class, () -> EmployeeId.fromFourDigits("31.2"));
    }
}
