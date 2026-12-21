package vault.client;

import vault.client.ApiClient.ApiException;
import vault.security.AccountKeyManager;
import vault.security.WrongPasswordException;

/**
 * Fetches (or creates, once) the signed-in account's key material.
 *
 * <p>The private key is generated on this machine, wrapped with a key derived from the login
 * password, and only then sent to the server in that wrapped form. On later sign-ins the same
 * material is fetched back and re-opened locally.
 */
public final class KeyMaterialBootstrap {

    private KeyMaterialBootstrap() {
    }

    /**
     * @return the account key manager, possibly locked when the stored key cannot be opened
     * @throws ApiException when the server cannot be reached or refuses the request
     */
    public static AccountKeyManager prepare(ApiClient client, String password) throws ApiException {
        if (client == null || password == null || password.isEmpty()) {
            throw new IllegalArgumentException("A signed-in client and the login password are required");
        }

        String response = client.request("GET_MY_KEY");
        if (response.startsWith("MY_KEY,")) {
            String[] parts = response.split(",", -1);
            if (parts.length < 4 || parts[1].isBlank() || parts[2].isBlank() || parts[3].isBlank()) {
                System.err.println("[KeyMaterialBootstrap] Malformed MY_KEY reply from the server");
                throw new ApiException("Your secure key could not be read from the vault server.");
            }
            String wrappedPersonalVaultKey = parts.length >= 5 && !parts[4].isBlank() ? parts[4] : null;
            try {
                return AccountKeyManager.unlock(password, parts[1], parts[2], parts[3], wrappedPersonalVaultKey);
            } catch (WrongPasswordException e) {
                System.err.println("[KeyMaterialBootstrap] Stored account key does not open with this password");
                return AccountKeyManager.locked(parts[1], parts[2], parts[3], wrappedPersonalVaultKey);
            }
        }

        if ("NO_KEY".equals(response)) {
            AccountKeyManager fresh = AccountKeyManager.createNew(password);
            String registration = client.request("SET_MY_KEY," + client.getAuthenticatedUserId()
                    + "," + fresh.getKeySaltBase64()
                    + "," + fresh.getPublicKeyBase64()
                    + "," + fresh.getWrappedPrivateKeyBase64()
                    + "," + fresh.getWrappedPersonalVaultKeyBase64());
            if (!registration.startsWith("SUCCESS")) {
                System.err.println("[KeyMaterialBootstrap] Key registration was refused: " + registration);
                throw new ApiException("Your secure key could not be set up on the vault server.");
            }
            return fresh;
        }

        System.err.println("[KeyMaterialBootstrap] Unexpected reply to the key request");
        throw new ApiException("Your secure key could not be prepared.");
    }
}
