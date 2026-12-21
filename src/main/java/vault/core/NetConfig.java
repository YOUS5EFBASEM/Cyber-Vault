package vault.core;

public final class NetConfig {

    public static final String DEFAULT_HOST = "localhost";
    public static final int DEFAULT_PORT = 2027;
    public static final String PORT_PROPERTY = "vault.port";
    public static final String PORT_ENV = "VAULT_PORT";

    private NetConfig() {
    }

    public static String resolveHost() {
        String propHost = System.getProperty("vault.host");
        if (propHost != null && !propHost.isBlank()) {
            return propHost.trim();
        }
        String envHost = System.getenv("VAULT_HOST");
        if (envHost != null && !envHost.isBlank()) {
            return envHost.trim();
        }
        return DEFAULT_HOST;
    }

    public static int resolvePort() {
        String propPort = System.getProperty(PORT_PROPERTY);
        if (propPort != null && !propPort.isBlank()) {
            Integer parsed = parseValidPort(propPort.trim());
            if (parsed != null) {
                return parsed;
            }
        }
        String envPort = System.getenv(PORT_ENV);
        if (envPort != null && !envPort.isBlank()) {
            Integer parsed = parseValidPort(envPort.trim());
            if (parsed != null) {
                return parsed;
            }
        }
        return DEFAULT_PORT;
    }

    private static Integer parseValidPort(String raw) {
        try {
            int port = Integer.parseInt(raw);
            if (port > 0 && port <= 65535) {
                return port;
            }
        } catch (NumberFormatException ignored) {
            // Invalid integer falls back to next source or default
        }
        return null;
    }
}