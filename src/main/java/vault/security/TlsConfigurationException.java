package vault.security;

/**
 * The encrypted connection cannot be set up, so it must not be attempted in the clear.
 *
 * <p>The message is written for the person using the app, not for a log: it says what is wrong
 * and what to do about it. Technical detail stays in the cause.
 */
public class TlsConfigurationException extends RuntimeException {

    public TlsConfigurationException(String message) {
        super(message);
    }

    public TlsConfigurationException(String message, Throwable cause) {
        super(message, cause);
    }
}
