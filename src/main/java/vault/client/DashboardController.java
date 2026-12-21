package vault.client;

import javafx.animation.FadeTransition;
import javafx.animation.Interpolator;
import javafx.animation.ParallelTransition;
import javafx.animation.PauseTransition;
import javafx.animation.ScaleTransition;
import javafx.animation.TranslateTransition;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.ComboBox;
import javafx.scene.control.DialogPane;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.cell.PropertyValueFactory;
import javafx.scene.effect.GaussianBlur;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Popup;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import javafx.stage.WindowEvent;
import javafx.util.Duration;
import vault.client.ApiClient.ApiException;
import vault.security.AccountKeyManager;
import vault.security.AESCipher;
import vault.security.CipherMechanism;
import vault.security.PasswordGenerator;
import vault.security.WrongPasswordException;

import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class DashboardController {

    @FXML private BorderPane shellBox;
    @FXML private Region navIndicator;
    @FXML private VBox navBox;
    @FXML private VBox sideMenuBox, contentAreaBox, ghostLockOverlay, mainContentBox, auditLogBox, changePasswordBox, searchBox, terminalBox, insertionBox, grantBox;
    @FXML private VBox accountsPageBox, permissionsPageBox;
    @FXML private PasswordField ghostUnlockField, currentPassField, newPassField, confirmPassField, passwordDisplayField, newPasswordField;
    @FXML private Button ghostUnlockBtn, personalSpaceBtn, companySpaceBtn, logoutBtn, changePassMenuBtn, auditLogBtn, refreshLogsBtn, submitPassChangeBtn, searchBtn, copyUserBtn, injectBtn, deleteEntryBtn, saveRecordBtn, grantBtn, revokeBtn, panicBtn;
    @FXML private Button generatePasswordBtn, copyGeneratedBtn;
    @FXML private ComboBox<String> passwordLengthBox;
    @FXML private Button accountsMenuBtn, permissionsMenuBtn, lockScreenBtn;
    @FXML private Label roleLabel, userIdLabel, userNameLabel, currentSpaceLabel, personalCountLabel, sharedCountLabel;
    @FXML private TextArea auditLogArea;
    @FXML private TextField searchWebsiteField, usernameDisplayField, newWebsiteField, newUsernameField, grantEmpIdField, grantWebsiteField;
    @FXML private HBox dashboardStatsBox;

    @FXML private VBox accessAuditBox;

    @FXML private TextField adminCreateNameField;
    @FXML private TextField adminCreatePassField;
    @FXML private Button adminCreateUserBtn;
    @FXML private VBox pendingAccountsCard;
    @FXML private VBox pendingAccountsList;

    @FXML private TextField accessAuditWebsiteField;
    @FXML private Button auditAccessBtn;
    @FXML private TableView<AuditRecord> accessAuditTable;
    @FXML private TableColumn<AuditRecord, String> auditIdCol;
    @FXML private TableColumn<AuditRecord, String> auditNameCol;
    @FXML private TableColumn<AuditRecord, String> auditTimeCol;

    private final Popup recommendationsPopup = new Popup();
    private final VBox suggestionsBox = new VBox();
    private final Popup auditRecommendationsPopup = new Popup();
    private final VBox auditSuggestionsBox = new VBox();

    private final CipherMechanism cipher = new AESCipher();

    private ApiClient apiClient;
    private String userId, userRole, activeSpace = "PERSONAL", decryptedPasswordHolder = "", departmentId = null;
    private String vaultKeyBase64 = "";
    private AccountKeyManager accountKeys;
    private boolean isPanicActive = false;
    private int failedUnlockAttempts = 0;

    private PauseTransition ghostTimer;

    private final Trie suggestionEngine = new Trie();
    private static final String[] DEFAULT_SITE_NAMES = {
            "facebook", "instagram", "whatsapp web", "tiktok", "snapchat", "x (twitter)", "linkedin",
            "reddit", "pinterest", "telegram", "discord", "threads", "tumblr",
            "youtube", "twitch", "netflix", "spotify", "shahid", "disney+", "prime video",
            "steam", "epic games", "playstation",
            "gmail", "outlook", "microsoft 365", "google drive", "icloud", "dropbox", "onedrive",
            "slack", "zoom", "notion", "trello", "asana", "jira", "figma", "canva", "miro",
            "github", "gitlab", "bitbucket",
            "amazon", "ebay", "aliexpress", "noon", "jumia", "shein", "temu", "etsy",
            "booking.com", "airbnb", "uber", "talabat",
            "paypal", "stripe", "binance", "fawry", "instapay", "paymob",
            "chatgpt", "claude", "gemini"
    };
    private static final class DecryptedPersonalEntry {
        final String website;
        String username;
        String password;

        DecryptedPersonalEntry(String website, String username, String password) {
            this.website = website;
            this.username = username;
            this.password = password;
        }

        void wipe() {
            this.username = "";
            this.password = "";
        }
    }

    public void initSession(String id, ApiClient client, String role, String vaultKeyBase64,
                            AccountKeyManager accountKeys) {
        if (client == null) {
            throw new IllegalArgumentException("ApiClient must not be null");
        }
        if (vaultKeyBase64 == null || vaultKeyBase64.isBlank()) {
            throw new IllegalArgumentException("Vault key must not be null or blank");
        }
        this.apiClient = client;
        this.userId = client.getAuthenticatedUserId() != null ? client.getAuthenticatedUserId() : id;
        this.userRole = client.getAuthenticatedRole() != null ? client.getAuthenticatedRole() : role;
        this.vaultKeyBase64 = vaultKeyBase64;
        this.accountKeys = accountKeys;
        // The look lives in vault.css; attach it as soon as this screen is on a window.
        if (shellBox != null) {
            shellBox.sceneProperty().addListener((obs, oldScene, newScene) -> applyTheme(newScene));
            applyTheme(shellBox.getScene());
        }
        if (accountKeys == null || !accountKeys.isUnlocked()) {
            System.err.println("[DashboardController] Shared vault key material is not available for this session");
        }

        userIdLabel.setText("ID: " + this.userId);
        userNameLabel.setText(this.userId);
        roleLabel.setText("ADMIN".equalsIgnoreCase(this.userRole) ? "Administrator" : "Employee");
        setRoleChip("ADMIN".equalsIgnoreCase(this.userRole));

        if ("ADMIN".equalsIgnoreCase(this.userRole)) {
            showMenu(accountsMenuBtn);
            showMenu(permissionsMenuBtn);
            showMenu(auditLogBtn);
            panicBtn.setVisible(true);
            panicBtn.setManaged(true);
            setupForensicLookup();
            setupAccountsPanel();
        }

        // The lock button needs the key material that proves the password, so it is only offered
        // when that material is loaded for this session.
        boolean canLock = accountKeys != null && accountKeys.isUnlocked();
        lockScreenBtn.setDisable(!canLock);
        if (!canLock) {
            System.err.println("[DashboardController] Screen lock is unavailable because the account key material is not loaded");
        }

        fetchOwnName();
        setupActions();
        setupHoverEffects();
        setupAutoCompleteEngine();
        setupAuditAutoCompleteEngine();
        switchSpace("PERSONAL");
        fetchDashboardStats();
        playDashboardOpeningAnimation();
        setupGhostLock();
        registerWindowCloseHook();
    }

    private void applyTheme(Scene scene) {
        if (scene == null) {
            return;
        }
        URL css = getClass().getResource("vault.css");
        if (css == null) {
            System.err.println("[DashboardController] vault.css is missing from the build");
            return;
        }
        String url = css.toExternalForm();
        if (!scene.getStylesheets().contains(url)) {
            scene.getStylesheets().add(url);
        }
    }

    private void setRoleChip(boolean admin) {
        if (roleLabel == null) {
            return;
        }
        roleLabel.getStyleClass().removeAll("role-chip-admin", "role-chip-user");
        roleLabel.getStyleClass().add(admin ? "role-chip-admin" : "role-chip-user");
    }

    private void setNavActive(Button menuButton, boolean active) {
        if (menuButton == null) {
            return;
        }
        if (active) {
            if (!menuButton.getStyleClass().contains("active")) {
                menuButton.getStyleClass().add("active");
            }
        } else {
            menuButton.getStyleClass().remove("active");
        }
    }

    /** A press darkens the button (from the stylesheet) and shrinks it a hair, with no bounce. */
    private void applyGentlePress(Button button) {
        if (button == null) {
            return;
        }
        button.setOnMousePressed(e -> scaleButton(button, 0.975));
        button.setOnMouseReleased(e -> scaleButton(button, 1.0));
    }

    private void scaleButton(Button button, double factor) {
        ScaleTransition press = new ScaleTransition(Duration.millis(90), button);
        press.setToX(factor);
        press.setToY(factor);
        press.setInterpolator(Interpolator.EASE_OUT);
        press.play();
    }

    private void showMenu(Button menuButton) {
        if (menuButton == null) {
            return;
        }
        menuButton.setVisible(true);
        menuButton.setManaged(true);
    }

    private void fetchOwnName() {
        if (userNameLabel == null || apiClient == null) {
            return;
        }
        new Thread(() -> {
            try {
                String response = apiClient.request("MY_NAME");
                if (response.startsWith("MY_NAME,")) {
                    String name = response.substring(8).trim();
                    if (!name.isEmpty() && !name.equalsIgnoreCase("Not Found")
                            && !name.equalsIgnoreCase("Unknown ID")) {
                        Platform.runLater(() -> userNameLabel.setText(name));
                    }
                }
            } catch (ApiException e) {
                System.err.println("[DashboardController] Could not load the signed-in name: " + e.getMessage());
            }
        }, "vault-name-worker").start();
    }

    private void registerWindowCloseHook() {
        Platform.runLater(() -> {
            if (logoutBtn != null && logoutBtn.getScene() != null && logoutBtn.getScene().getWindow() != null) {
                logoutBtn.getScene().getWindow().addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, event -> {
                    if (ghostTimer != null) {
                        ghostTimer.stop();
                    }
                    clearSensitiveData();
                    vaultKeyBase64 = "";
                    if (apiClient != null) {
                        apiClient.close();
                    }
                });
            }
        });
    }

    private void setupForensicLookup() {
        HBox lookupBox = new HBox(12);
        lookupBox.setAlignment(Pos.CENTER_LEFT);
        lookupBox.getStyleClass().add("lookup-row");

        Label titleLabel = new Label("Forensic Lookup:");
        titleLabel.getStyleClass().add("card-label");

        TextField lookupField = new TextField();
        lookupField.setPromptText("Enter EMP-ID (e.g. EMP-1234)");
        lookupField.setPrefWidth(240);
        lookupField.getStyleClass().add("field");

        Button lookupBtn = new Button("Reveal Identity");
        lookupBtn.getStyleClass().add("btn-primary");
        applyGentlePress(lookupBtn);

        lookupBtn.setOnAction(e -> {
            String targetId = lookupField.getText().trim().toUpperCase();
            if (!targetId.isEmpty()) {
                performIdentityLookup(targetId);
            }
        });

        lookupBox.getChildren().addAll(titleLabel, lookupField, lookupBtn);

        auditLogBox.getChildren().add(0, lookupBox);
    }

    private void performIdentityLookup(String targetId) {
        if (!isProtocolSafe(targetId)) {
            return;
        }
        new Thread(() -> {
            try {
                String response = apiClient.request("LOOKUP_USER," + userId + "," + targetId);
                Platform.runLater(() -> {
                    if (response.startsWith("USER_NAME,")) {
                        String realName = response.substring(10);
                        if (realName.equals("NOT_FOUND") || realName.equals("UNKNOWN_ID")) {
                            showRedAlert("Investigation Result", "No employee found with ID: " + targetId);
                        } else {
                            showAlert("Identity Revealed", "Target ID: " + targetId + "\nReal Name: " + realName, false);
                        }
                    } else {
                        showRedAlert("Lookup Error", "Could not look up that employee ID.");
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Identity lookup failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Lookup Error", e.getMessage()));
            }
        }, "vault-lookup-worker").start();
    }

    private void adminCreateNewUser() {
        String name = adminCreateNameField.getText().trim();
        String pass = adminCreatePassField.getText().trim();
        if (name.isEmpty() || pass.isEmpty()) {
            showAlert("Missing Info", "Please enter both the employee's name and a default password.", true);
            return;
        }
        if (!isProtocolSafe(name) || !isProtocolSafe(pass)) {
            showRedAlert("Security Block", "Invalid characters detected.");
            return;
        }

        new Thread(() -> {
            try {
                String response = apiClient.request("ADMIN_CREATE_USER," + userId + "," + pass + "," + name);
                Platform.runLater(() -> {
                    if (response.startsWith("SUCCESS,")) {
                        String newId = response.substring(8);
                        showAlert("Account Created", "Employee Name: " + name + "\nNew ID: " + newId + "\nDefault Password: " + pass, false);
                        adminCreateNameField.clear();
                        adminCreatePassField.clear();
                        fetchLogs();
                    } else {
                        showRedAlert("Error", "Failed to create user account.");
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Admin create user failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Error", e.getMessage()));
            }
        }, "vault-create-user-worker").start();
    }

    private void performWebsiteAccessAudit() {
        String website = accessAuditWebsiteField.getText().trim().toLowerCase();
        if (website.isEmpty()) {
            return;
        }
        new Thread(() -> {
            try {
                String response = apiClient.request("GET_PERMITTED_USERS," + userId + "," + website);
                Platform.runLater(() -> {
                    ObservableList<AuditRecord> dataList = FXCollections.observableArrayList();
                    if (response.startsWith("PERMITTED_USERS,")) {
                        String rawData = response.substring(16);
                        if (!rawData.isEmpty()) {
                            for (String entry : rawData.split(";;")) {
                                if (entry.isEmpty()) {
                                    continue;
                                }
                                String[] parts = entry.split(";");
                                if (parts.length >= 3) {
                                    dataList.add(new AuditRecord(parts[0], parts[1], parts[2]));
                                }
                            }
                        }
                    }
                    accessAuditTable.setItems(dataList);
                    if (dataList.isEmpty()) {
                        showAlert("Audit Note", "No specific employee access lists found for: " + website, false);
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Access audit failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Audit Error", e.getMessage()));
            }
        }, "vault-access-audit-worker").start();
    }

    private void setupGhostLock() {
        ghostTimer = new PauseTransition(Duration.seconds(120));
        ghostTimer.setOnFinished(e -> activateGhostLock());
        Platform.runLater(() -> {
            Scene scene = personalSpaceBtn.getScene();
            if (scene != null) {
                scene.addEventFilter(javafx.scene.input.MouseEvent.ANY, e -> resetGhostTimer());
                scene.addEventFilter(KeyEvent.ANY, e -> resetGhostTimer());
            }
            resetGhostTimer();
        });
        ghostUnlockBtn.setOnAction(e -> unlockGhostLock());
    }

    private void resetGhostTimer() {
        if (!ghostLockOverlay.isVisible() && ghostTimer != null) {
            ghostTimer.playFromStart();
        }
    }

    private void activateGhostLock() {
        ghostTimer.stop();
        if (ghostLockOverlay.isVisible()) {
            return;
        }
        shellBox.setEffect(new GaussianBlur(25));
        clearSensitiveData();
        ghostLockOverlay.setVisible(true);
        ghostLockOverlay.setManaged(true);
        ghostLockOverlay.setOpacity(0);
        ghostLockOverlay.setScaleX(0.985);
        ghostLockOverlay.setScaleY(0.985);
        FadeTransition fade = new FadeTransition(Duration.millis(220), ghostLockOverlay);
        fade.setFromValue(0.0);
        fade.setToValue(1.0);
        ScaleTransition grow = new ScaleTransition(Duration.millis(220), ghostLockOverlay);
        grow.setFromX(0.985);
        grow.setFromY(0.985);
        grow.setToX(1.0);
        grow.setToY(1.0);
        grow.setInterpolator(Interpolator.EASE_OUT);
        new ParallelTransition(fade, grow).play();
    }

    private void unlockGhostLock() {
        String input = ghostUnlockField.getText();
        if (input == null || input.isEmpty()) {
            ghostUnlockField.clear();
            return;
        }

        try {
            // The account password is checked the same way the sign-in does it: by opening the
            // stored keys with it. The personal vault key itself is random, so comparing it with a
            // derived key would never work.
            boolean passwordFits = accountKeys != null
                    ? accountKeys.unlockWith(input)
                    : MessageDigest.isEqual(vaultKeyBase64.getBytes(StandardCharsets.UTF_8),
                    AESCipher.deriveKey(input).getBytes(StandardCharsets.UTF_8));

            if (passwordFits) {
                failedUnlockAttempts = 0;
                ghostUnlockField.clear();
                shellBox.setEffect(null);
                ghostLockOverlay.setVisible(false);
                ghostLockOverlay.setManaged(false);
                if (accountKeys != null && !accountKeys.isUnlocked()) {
                    if (!accountKeys.unlockWith(input)) {
                        System.err.println("[DashboardController] Account key material stayed locked after a local unlock");
                    }
                }
                resetGhostTimer();
            } else {
                failedUnlockAttempts++;
                if (failedUnlockAttempts >= 3) {
                    sendSecurityAlert("GHOST_LOCK_BRUTE_FORCE");
                    ghostUnlockField.setDisable(true);
                    ghostUnlockBtn.setDisable(true);
                    ghostUnlockBtn.setText("LOCKED...");
                    PauseTransition penalty = new PauseTransition(Duration.seconds(failedUnlockAttempts * 2));
                    penalty.setOnFinished(ev -> {
                        ghostUnlockField.setDisable(false);
                        ghostUnlockBtn.setDisable(false);
                        ghostUnlockBtn.setText("UNLOCK SCREEN");
                    });
                    penalty.play();
                } else {
                    showRedAlert("Unlock Failed", "Wrong password.");
                }
                ghostUnlockField.clear();
            }
        } catch (Exception e) {
            System.err.println("[DashboardController] Local ghost lock key derivation failed");
            failedUnlockAttempts++;
            showRedAlert("Unlock Failed", "Wrong password.");
            ghostUnlockField.clear();
        }
    }

    static class TrieNode {
        Map<Character, TrieNode> children = new HashMap<>();
        boolean isEndOfWord;
    }

    static class Trie {
        TrieNode root = new TrieNode();

        void insert(String word) {
            TrieNode current = root;
            for (char l : word.toCharArray()) {
                current = current.children.computeIfAbsent(l, k -> new TrieNode());
            }
            current.isEndOfWord = true;
        }

        void collectAllWords(TrieNode node, String prefix, List<String> result) {
            if (node.isEndOfWord) {
                result.add(prefix);
            }
            for (Map.Entry<Character, TrieNode> child : node.children.entrySet()) {
                collectAllWords(child.getValue(), prefix + child.getKey(), result);
            }
        }

        List<String> getWordsWithPrefix(String prefix) {
            List<String> result = new ArrayList<>();
            TrieNode current = root;
            for (char l : prefix.toCharArray()) {
                current = current.children.get(l);
                if (current == null) {
                    return result;
                }
            }
            collectAllWords(current, prefix, result);
            return result;
        }

        void clear() {
            root = new TrieNode();
        }
    }

    private void preloadSuggestions() {
        suggestionEngine.clear();
        for (String name : DEFAULT_SITE_NAMES) {
            suggestionEngine.insert(name);
        }
        new Thread(() -> {
            try {
                String response = apiClient.request("SUGGEST," + userId + "," + activeSpace + "," + (departmentId != null ? departmentId : "NONE") + ",");
                if (response.startsWith("SUGGESTIONS,") && response.length() > 12) {
                    String raw = response.substring(12);
                    for (String web : raw.split(";")) {
                        if (!web.isEmpty()) {
                            suggestionEngine.insert(web.toLowerCase());
                        }
                    }
                }
            } catch (ApiException e) {
                System.err.println("[DashboardController] Failed preloading suggestions: " + e.getMessage());
            }
        }, "vault-suggestions-worker").start();
    }

    private void setupAutoCompleteEngine() {
        recommendationsPopup.setAutoHide(true);
        suggestionsBox.getStyleClass().add("popup-list");
        recommendationsPopup.getContent().add(suggestionsBox);
        searchWebsiteField.textProperty().addListener((obs, oldText, newText) -> {
            String query = newText.trim().toLowerCase();
            if (query.isEmpty()) {
                Platform.runLater(recommendationsPopup::hide);
                return;
            }
            List<String> results = suggestionEngine.getWordsWithPrefix(query);
            Platform.runLater(() -> updateRecommendationsPopup(results.toArray(new String[0])));
        });
        searchWebsiteField.focusedProperty().addListener((obs, oldVal, newVal) -> {
            if (!newVal) {
                recommendationsPopup.hide();
            }
        });
        newWebsiteField.textProperty().addListener((obs, oldText, newText) -> {
            String query = newText == null ? "" : newText.trim().toLowerCase();
            if (query.isEmpty()) {
                Platform.runLater(recommendationsPopup::hide);
                return;
            }
            List<String> results = suggestionEngine.getWordsWithPrefix(query);
            Platform.runLater(() -> updateNewSitePopup(results.toArray(new String[0])));
        });
        newWebsiteField.focusedProperty().addListener((obs, oldVal, newVal) -> {
            if (!newVal) {
                recommendationsPopup.hide();
            }
        });
    }

    private void updateNewSitePopup(String[] suggestions) {
        suggestionsBox.getChildren().clear();
        if (suggestions.length == 0) {
            recommendationsPopup.hide();
            return;
        }
        for (String suggestion : suggestions) {
            Label itemLabel = new Label(suggestion);
            String defaultStyle = "-fx-text-fill: #1c2b26; -fx-font-size: 13px; -fx-padding: 8 20 8 15; -fx-background-color: transparent; -fx-background-radius: 6;";
            String hoverStyle = "-fx-text-fill: #17694f; -fx-font-size: 13px; -fx-padding: 8 20 8 15; -fx-background-color: #e6f4ee; -fx-background-radius: 6; -fx-cursor: hand;";
            itemLabel.setStyle(defaultStyle);
            itemLabel.setPrefWidth(newWebsiteField.getWidth() - 10);
            itemLabel.setOnMouseEntered(e -> {
                itemLabel.setStyle(hoverStyle);
            });
            itemLabel.setOnMouseExited(e -> itemLabel.setStyle(defaultStyle));
            itemLabel.setOnMouseClicked(e -> {
                newWebsiteField.setText(suggestion);
                recommendationsPopup.hide();
                newUsernameField.requestFocus();
            });
            suggestionsBox.getChildren().add(itemLabel);
        }
        if (!recommendationsPopup.isShowing()) {
            javafx.geometry.Point2D p = newWebsiteField.localToScreen(0.0, 0.0);
            if (p != null) {
                recommendationsPopup.show(newWebsiteField, p.getX(), p.getY() + newWebsiteField.getHeight() + 4);
            }
        }
    }

    private void setupAuditAutoCompleteEngine() {
        auditRecommendationsPopup.setAutoHide(true);
        auditSuggestionsBox.getStyleClass().add("popup-list");
        auditRecommendationsPopup.getContent().add(auditSuggestionsBox);
        accessAuditWebsiteField.textProperty().addListener((obs, oldText, newText) -> {
            String query = newText.trim().toLowerCase();
            if (query.isEmpty()) {
                Platform.runLater(auditRecommendationsPopup::hide);
                return;
            }
            new Thread(() -> {
                try {
                    String response = apiClient.request("SUGGEST," + userId + ",COMPANY," + (departmentId != null ? departmentId : "NONE") + "," + query);
                    if (response.startsWith("SUGGESTIONS,")) {
                        String[] suggestions = response.length() > 12 ? response.substring(12).split(";") : new String[0];
                        Platform.runLater(() -> updateAuditSearchPopup(suggestions));
                    }
                } catch (ApiException e) {
                    System.err.println("[DashboardController] Audit suggestion lookup failed: " + e.getMessage());
                }
            }, "vault-audit-suggest-worker").start();
        });
        accessAuditWebsiteField.focusedProperty().addListener((obs, oldVal, newVal) -> {
            if (!newVal) {
                auditRecommendationsPopup.hide();
            }
        });
    }

    private void updateAuditSearchPopup(String[] suggestions) {
        auditSuggestionsBox.getChildren().clear();
        boolean hasValidSuggestions = false;
        for (String suggestion : suggestions) {
            if (suggestion == null || suggestion.trim().isEmpty()) {
                continue;
            }
            hasValidSuggestions = true;
            Label itemLabel = new Label(suggestion);
            String defaultStyle = "-fx-text-fill: #1c2b26; -fx-font-size: 13px; -fx-padding: 8 20 8 15; -fx-background-color: transparent; -fx-background-radius: 6;";
            String hoverStyle = "-fx-text-fill: #f15153; -fx-font-weight: bold; -fx-font-size: 13px; -fx-padding: 8 20 8 15; -fx-background-color: #11111a; -fx-background-radius: 6; -fx-cursor: hand;";
            itemLabel.setStyle(defaultStyle);
            itemLabel.setPrefWidth(accessAuditWebsiteField.getWidth() - 10);
            itemLabel.setOnMouseEntered(e -> {
                itemLabel.setStyle(hoverStyle);
            });
            itemLabel.setOnMouseExited(e -> itemLabel.setStyle(defaultStyle));
            itemLabel.setOnMouseClicked(e -> {
                accessAuditWebsiteField.setText(suggestion);
                auditRecommendationsPopup.hide();
                performWebsiteAccessAudit();
            });
            auditSuggestionsBox.getChildren().add(itemLabel);
        }
        if (hasValidSuggestions && !auditRecommendationsPopup.isShowing()) {
            javafx.geometry.Point2D p = accessAuditWebsiteField.localToScreen(0.0, 0.0);
            if (p != null) {
                auditRecommendationsPopup.show(accessAuditWebsiteField, p.getX(), p.getY() + accessAuditWebsiteField.getHeight() + 4);
            }
        } else if (!hasValidSuggestions) {
            auditRecommendationsPopup.hide();
        }
    }

    private void updateRecommendationsPopup(String[] suggestions) {
        suggestionsBox.getChildren().clear();
        if (suggestions.length == 0 || (suggestions.length == 1 && suggestions[0].isEmpty())) {
            recommendationsPopup.hide();
            return;
        }
        for (String suggestion : suggestions) {
            Label itemLabel = new Label(suggestion);
            String defaultStyle = "-fx-text-fill: #1c2b26; -fx-font-size: 13px; -fx-padding: 8 20 8 15; -fx-background-color: transparent; -fx-background-radius: 6;";
            String hoverStyle = "-fx-text-fill: #17694f; -fx-font-size: 13px; -fx-padding: 8 20 8 15; -fx-background-color: #e6f4ee; -fx-background-radius: 6; -fx-cursor: hand;";
            itemLabel.setStyle(defaultStyle);
            itemLabel.setPrefWidth(searchWebsiteField.getWidth() - 10);
            itemLabel.setOnMouseEntered(e -> {
                itemLabel.setStyle(hoverStyle);
            });
            itemLabel.setOnMouseExited(e -> itemLabel.setStyle(defaultStyle));
            itemLabel.setOnMouseClicked(e -> {
                searchWebsiteField.setText(suggestion);
                recommendationsPopup.hide();
                fetchRecord();
            });
            suggestionsBox.getChildren().add(itemLabel);
        }
        if (!recommendationsPopup.isShowing()) {
            javafx.geometry.Point2D p = searchWebsiteField.localToScreen(0.0, 0.0);
            if (p != null) {
                recommendationsPopup.show(searchWebsiteField, p.getX(), p.getY() + searchWebsiteField.getHeight() + 4);
            }
        }
    }

    private void clearSensitiveData() {
        this.decryptedPasswordHolder = "";
        passwordDisplayField.clear();
        usernameDisplayField.clear();
        Clipboard.getSystemClipboard().clear();
        if (accountKeys != null) {
            accountKeys.lock();
        }
    }

    private boolean isProtocolSafe(String input) {
        return input != null && !input.contains(",") && !input.contains("\n") && !input.contains("\r");
    }

    private void sendSecurityAlert(String type) {
        new Thread(() -> {
            try {
                apiClient.request("ALERT," + userId + "," + type);
            } catch (ApiException e) {
                System.err.println("[DashboardController] Failed sending security alert: " + e.getMessage());
            }
        }, "vault-alert-worker").start();
    }

    /** The accounts panel: everybody in the vault, with the action that fits their state. */
    private void setupAccountsPanel() {
        if (pendingAccountsCard == null || pendingAccountsList == null) {
            return;
        }
        pendingAccountsCard.setVisible(true);
        pendingAccountsCard.setManaged(true);
        refreshAccounts();
    }

    private void refreshAccounts() {
        if (pendingAccountsList == null || apiClient == null) {
            return;
        }
        new Thread(() -> {
            try {
                String reply = apiClient.request("GET_ALL_ACCOUNTS," + userId);
                List<String[]> accounts = parseAccounts(reply);
                Platform.runLater(() -> showAccounts(accounts));
            } catch (ApiException e) {
                System.err.println("[DashboardController] Could not load the account list: " + e.getMessage());
            }
        }, "vault-accounts").start();
    }

    /** Reads ACCOUNTS,id|name|state,... into {id, name, state}. */
    private static List<String[]> parseAccounts(String reply) {
        List<String[]> accounts = new ArrayList<>();
        if (reply == null || !reply.startsWith("ACCOUNTS")) {
            return accounts;
        }
        String[] parts = reply.split(",", -1);
        for (int i = 1; i < parts.length; i++) {
            String entry = parts[i].trim();
            if (entry.isEmpty()) {
                continue;
            }
            String[] fields = entry.split("\\|", -1);
            if (fields.length < 3 || fields[0].isBlank()) {
                continue;
            }
            accounts.add(new String[]{fields[0].trim(), fields[1].trim(), fields[2].trim()});
        }
        return accounts;
    }

    private void showAccounts(List<String[]> accounts) {
        if (pendingAccountsList == null) {
            return;
        }
        pendingAccountsList.getChildren().clear();
        if (accounts.isEmpty()) {
            Label none = new Label("There are no accounts yet.");
            none.getStyleClass().add("empty-state");
            pendingAccountsList.getChildren().add(none);
            return;
        }
        for (String[] account : accounts) {
            pendingAccountsList.getChildren().add(buildAccountRow(account[0], account[1], account[2]));
        }
    }

    private static String stateText(String state) {
        if ("ACTIVE".equalsIgnoreCase(state)) {
            return "Active";
        }
        if ("PENDING".equalsIgnoreCase(state)) {
            return "Waiting for approval";
        }
        if ("LOCKED".equalsIgnoreCase(state)) {
            return "Locked";
        }
        if ("OFFBOARDED".equalsIgnoreCase(state)) {
            return "Offboarded";
        }
        return state;
    }

    private HBox buildAccountRow(String employeeId, String fullName, String state) {
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);
        row.getStyleClass().add("account-row");

        Label name = new Label(fullName.isEmpty() ? employeeId : fullName + "  (" + employeeId + ")");
        name.getStyleClass().add("account-name");
        HBox.setHgrow(name, Priority.ALWAYS);

        Label stateLabel = new Label(stateText(state));
        stateLabel.getStyleClass().addAll("chip", "LOCKED".equalsIgnoreCase(state) ? "chip-locked"
                : "PENDING".equalsIgnoreCase(state) ? "chip-pending"
                : "OFFBOARDED".equalsIgnoreCase(state) ? "chip-offboarded" : "chip-active");

        row.getChildren().addAll(name, stateLabel);

        if ("PENDING".equalsIgnoreCase(state)) {
            Button activate = new Button("Activate");
            activate.getStyleClass().add("btn-primary");
            activate.setOnAction(e -> changeAccount("ACTIVATE_USER", employeeId, false, fullName));

            Button reject = new Button("Reject");
            reject.getStyleClass().add("btn-danger");
            reject.setOnAction(e -> changeAccount("REJECT_USER", employeeId, false, fullName));

            row.getChildren().addAll(activate, reject);
        } else if ("OFFBOARDED".equalsIgnoreCase(state)) {
            Label gone = new Label("No access");
            gone.getStyleClass().add("empty-state");
            row.getChildren().add(gone);
        } else if ("LOCKED".equalsIgnoreCase(state)) {
            Button unlock = new Button("Unlock");
            unlock.getStyleClass().add("btn-primary");
            unlock.setOnAction(e -> changeAccount("UNLOCK_USER", employeeId, false, fullName));

            Button offboard = new Button("Offboard");
            offboard.getStyleClass().add("btn-danger");
            offboard.setOnAction(e -> offboardAccount(employeeId, fullName));

            row.getChildren().addAll(unlock, offboard);
        } else if (employeeId.equalsIgnoreCase(userId)) {
            Label self = new Label("This is you");
            self.getStyleClass().add("empty-state");
            row.getChildren().add(self);
        } else {
            Button lock = new Button("Lock");
            lock.getStyleClass().add("btn-danger");
            lock.setOnAction(e -> changeAccount("LOCK_USER", employeeId, true, fullName));

            Button offboard = new Button("Offboard");
            offboard.getStyleClass().add("btn-danger");
            offboard.setOnAction(e -> offboardAccount(employeeId, fullName));

            row.getChildren().addAll(lock, offboard);
        }
        fadeInRow(row);
        return row;
    }

    /** A new row in a list settles in rather than appearing with a jolt. */
    private void fadeInRow(javafx.scene.Node row) {
        row.setOpacity(0);
        FadeTransition fade = new FadeTransition(Duration.millis(200), row);
        fade.setFromValue(0.0);
        fade.setToValue(1.0);
        fade.play();
    }

    /** Plain confirmation before switching somebody off. */
    private boolean confirmLock(String fullName) {
        Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
        alert.setTitle("Lock this account");
        alert.setHeaderText("Lock " + fullName + "?");
        alert.setContentText("They will not be able to sign in until you unlock the account. "
                + "A window that is already open keeps working until it is closed.");
        return alert.showAndWait().filter(choice -> choice == ButtonType.OK).isPresent();
    }

    /**
     * One action that takes a person off the vault: every shared password they could open is taken
     * back, their account is closed, and the administrator is told which passwords to change.
     */
    private void offboardAccount(String employeeId, String fullName) {
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.setTitle("Offboard this person");
        confirm.setHeaderText("Offboard " + (fullName.isEmpty() ? employeeId : fullName) + "?");
        confirm.setContentText("They lose access to every shared password and cannot sign in again. "
                + "Their personal passwords stay in the vault. You will see which shared passwords to change next.");
        if (confirm.showAndWait().filter(choice -> choice == ButtonType.OK).isEmpty()) {
            return;
        }
        new Thread(() -> {
            try {
                String reply = apiClient.request("OFFBOARD_USER," + userId + "," + employeeId);
                Platform.runLater(() -> {
                    if (reply != null && reply.startsWith("OFFBOARDED,")) {
                        String[] parts = reply.split(",", -1);
                        List<String> sites = new ArrayList<>();
                        if (parts.length >= 3 && !parts[2].isBlank()) {
                            for (String site : parts[2].split(";")) {
                                if (!site.isBlank()) {
                                    sites.add(site.trim());
                                }
                            }
                        }
                        showOffboarded(employeeId, fullName, sites);
                        refreshAccounts();
                    } else {
                        showRedAlert("Not Changed", plainReason(reply));
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Could not offboard the account: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Not Changed", e.getMessage()));
            }
        }, "vault-offboard").start();
    }

    /** Says what happened, and which shared passwords now need changing. */
    private void showOffboarded(String employeeId, String fullName, List<String> sites) {
        Alert done = new Alert(Alert.AlertType.INFORMATION);
        done.setTitle("Offboarded");
        String who = fullName.isEmpty() ? employeeId : fullName;
        done.setHeaderText(who + " is offboarded");
        if (sites.isEmpty()) {
            done.setContentText("They could not open any shared passwords, so nothing else needs doing.");
        } else {
            StringBuilder text = new StringBuilder("Access taken back from ")
                    .append(sites.size() == 1 ? "1 shared password:" : sites.size() + " shared passwords:")
                    .append("\n\n");
            for (String site : sites) {
                text.append("  -  ").append(site).append('\n');
            }
            text.append("\nChange these in Company Vault so they do not keep working anywhere else.");
            done.setContentText(text.toString());
        }
        done.showAndWait();
    }

    /** Turns a server reply into a sentence a person can act on. */
    private static String plainReason(String reply) {
        if (reply == null) {
            return "That account could not be offboarded. Check the list again.";
        }
        if (reply.contains("CANNOT_OFFBOARD_SELF")) {
            return "You cannot offboard your own account.";
        }
        if (reply.contains("ALREADY_OFFBOARDED")) {
            return "That account is already offboarded.";
        }
        if (reply.contains("LAST_ADMIN")) {
            return "The vault must keep one administrator who can sign in.";
        }
        if (reply.contains("NO_SUCH_ACCOUNT")) {
            return "That account is no longer in the list.";
        }
        return "That account could not be offboarded. Check the list again.";
    }

    private void changeAccount(String command, String employeeId, boolean needsConfirmation, String fullName) {
        if (needsConfirmation && !confirmLock(fullName)) {
            return;
        }
        new Thread(() -> {
            try {
                String reply = apiClient.request(command + "," + userId + "," + employeeId);
                Platform.runLater(() -> {
                    if (reply.startsWith("SUCCESS")) {
                        refreshAccounts();
                    } else {
                        showRedAlert("Not Changed", "That account could not be updated. Check the list again.");
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Could not change the account: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Not Changed", e.getMessage()));
            }
        }, "vault-account-change").start();
    }

    private void setupActions() {
        personalSpaceBtn.setOnAction(e -> {
            switchSpace("PERSONAL");
        });
        companySpaceBtn.setOnAction(e -> {
            // The shared space is decided per entry by the admin's grant, so everyone goes
            // straight in; an entry that was not granted simply is not there.
            switchSpace("COMPANY");
        });
        changePassMenuBtn.setOnAction(e -> {
            switchSpace("SETTINGS");
        });
        accountsMenuBtn.setOnAction(e -> {
            switchSpace("ACCOUNTS");
        });
        permissionsMenuBtn.setOnAction(e -> {
            switchSpace("PERMISSIONS");
        });
        submitPassChangeBtn.setOnAction(e -> {
            submitPasswordChange();
        });
        auditLogBtn.setOnAction(e -> {
            switchSpace("LOG");
        });
        lockScreenBtn.setOnAction(e -> {
            activateGhostLock();
            ghostUnlockField.requestFocus();
        });
        refreshLogsBtn.setOnAction(e -> {
            fetchLogs();
        });
        searchBtn.setOnAction(e -> {
            fetchRecord();
        });
        saveRecordBtn.setOnAction(e -> {
            saveRecord();
        });
        if (passwordLengthBox != null) {
            passwordLengthBox.getItems().addAll("12", "16", "20", "24", "32");
            passwordLengthBox.setValue("16");
        }
        if (generatePasswordBtn != null) {
            generatePasswordBtn.setOnAction(e -> fillInAGeneratedPassword());
        }
        if (copyGeneratedBtn != null) {
            copyGeneratedBtn.setOnAction(e -> copyToClipboard(newPasswordField.getText(), false));
        }
        grantBtn.setOnAction(e -> {
            grantAccess();
        });
        revokeBtn.setOnAction(e -> {
            revokeAccess();
        });
        copyUserBtn.setOnAction(e -> {
            copyToClipboard(usernameDisplayField.getText(), false);
        });
        injectBtn.setOnAction(e -> {
            copyToClipboard(this.decryptedPasswordHolder, true);
        });
        if (deleteEntryBtn != null) {
            deleteEntryBtn.setOnAction(e -> {
                confirmAndDeleteEntry();
            });
        }
        logoutBtn.setOnAction(e -> {
            logout();
        });
        if (panicBtn != null) {
            panicBtn.setOnAction(e -> {
                toggleKillSwitch();
            });
        }

        if (adminCreateUserBtn != null) {
            adminCreateUserBtn.setOnAction(e -> {
                adminCreateNewUser();
            });
            applyGentlePress(adminCreateUserBtn);
        }
        if (auditAccessBtn != null) {
            auditAccessBtn.setOnAction(e -> {
                performWebsiteAccessAudit();
            });
            applyGentlePress(auditAccessBtn);
        }
        if (auditIdCol != null) {
            Label nothingYet = new Label("No one has been given access to a site yet.");
            nothingYet.getStyleClass().add("empty-state");
            accessAuditTable.setPlaceholder(nothingYet);
            auditIdCol.setCellValueFactory(new PropertyValueFactory<>("id"));
            auditNameCol.setCellValueFactory(new PropertyValueFactory<>("name"));
            auditTimeCol.setCellValueFactory(new PropertyValueFactory<>("time"));
        }
    }

    private void playDashboardOpeningAnimation() {
        dashboardStatsBox.setOpacity(0);
        Platform.runLater(() -> {
            FadeTransition fade = new FadeTransition(Duration.millis(600), dashboardStatsBox);
            fade.setFromValue(0.0);
            fade.setToValue(1.0);
            ScaleTransition scale = new ScaleTransition(Duration.millis(500), dashboardStatsBox);
            scale.setFromX(0.9);
            scale.setFromY(0.9);
            scale.setToX(1.0);
            scale.setToY(1.0);
            scale.setInterpolator(Interpolator.EASE_OUT);
            ParallelTransition pt = new ParallelTransition(fade, scale);
            pt.play();
        });
    }

    private void playSmoothEntrance(VBox box) {
        if (box == null) {
            return;
        }
        int index = 0;
        for (javafx.scene.Node child : box.getChildrenUnmodifiable()) {
            if (!child.isVisible() || !child.isManaged()) {
                continue;
            }
            child.setOpacity(0);
            child.setTranslateY(10);
            FadeTransition fade = new FadeTransition(Duration.millis(200), child);
            fade.setFromValue(0.0);
            fade.setToValue(1.0);
            TranslateTransition rise = new TranslateTransition(Duration.millis(200), child);
            rise.setFromY(10);
            rise.setToY(0);
            rise.setInterpolator(Interpolator.EASE_OUT);
            ParallelTransition settle = new ParallelTransition(fade, rise);
            settle.setDelay(Duration.millis(45L * index));
            settle.play();
            index++;
        }
    }

    private void applyButtonPremiumEffect(Button btn, String normalColor, String hoverColor, boolean isTransparent) {
        String textFill = isTransparent ? "#a259ff" : "white", border = isTransparent ? "#a259ff" : "transparent";
        btn.setOnMouseEntered(e -> {
            btn.setStyle("-fx-background-color: " + hoverColor + "; -fx-text-fill: " + textFill + "; -fx-background-radius: 8; -fx-font-weight: bold; -fx-cursor: hand; -fx-border-color: " + border + ";");
            ScaleTransition scale = new ScaleTransition(Duration.millis(150), btn);
            scale.setToX(1.03);
            scale.setToY(1.03);
            scale.play();
        });
        btn.setOnMouseExited(e -> {
            btn.setStyle("-fx-background-color: " + normalColor + "; -fx-text-fill: " + textFill + "; -fx-background-radius: 8; -fx-font-weight: bold; -fx-border-color: " + border + ";");
            ScaleTransition scale = new ScaleTransition(Duration.millis(150), btn);
            scale.setToX(1.0);
            scale.setToY(1.0);
            scale.play();
        });
    }

    private void applyScaleHover(Button btn) {
        btn.setOnMouseEntered(e -> {
            ScaleTransition scale = new ScaleTransition(Duration.millis(150), btn);
            scale.setToX(1.03);
            scale.setToY(1.03);
            scale.play();
        });
        btn.setOnMouseExited(e -> {
            ScaleTransition scale = new ScaleTransition(Duration.millis(150), btn);
            scale.setToX(1.0);
            scale.setToY(1.0);
            scale.play();
        });
    }

    private void setupHoverEffects() {
        applyGentlePress(personalSpaceBtn);
        applyGentlePress(companySpaceBtn);
        applyGentlePress(accountsMenuBtn);
        applyGentlePress(permissionsMenuBtn);
        applyGentlePress(auditLogBtn);
        applyGentlePress(changePassMenuBtn);
        applyGentlePress(lockScreenBtn);
        applyGentlePress(logoutBtn);
        applyGentlePress(searchBtn);
        applyGentlePress(saveRecordBtn);
        applyGentlePress(copyUserBtn);
        applyGentlePress(injectBtn);
        applyGentlePress(deleteEntryBtn);
        applyGentlePress(ghostUnlockBtn);
    }

    private void highlightNav(String space) {
        Button active = "PERSONAL".equals(space) ? personalSpaceBtn
                : "COMPANY".equals(space) ? companySpaceBtn
                : "ACCOUNTS".equals(space) ? accountsMenuBtn
                : "PERMISSIONS".equals(space) ? permissionsMenuBtn
                : "LOG".equals(space) ? auditLogBtn
                : changePassMenuBtn;
        setNavActive(personalSpaceBtn, active == personalSpaceBtn);
        setNavActive(companySpaceBtn, active == companySpaceBtn);
        setNavActive(accountsMenuBtn, active == accountsMenuBtn);
        setNavActive(permissionsMenuBtn, active == permissionsMenuBtn);
        setNavActive(auditLogBtn, active == auditLogBtn);
        setNavActive(changePassMenuBtn, active == changePassMenuBtn);
        moveNavIndicator(active);
    }

    /** The tinted background slides to the new item instead of jumping. */
    private void moveNavIndicator(Button active) {
        if (navIndicator == null || active == null) {
            return;
        }
        Platform.runLater(() -> {
            double target = active.getBoundsInParent().getMinY();
            if (Math.abs(navIndicator.getTranslateY() - target) < 0.5) {
                return;
            }
            TranslateTransition travel = new TranslateTransition(Duration.millis(180), navIndicator);
            travel.setToY(target);
            travel.setInterpolator(Interpolator.EASE_BOTH);
            travel.play();
        });
    }

    private void switchSpace(String space) {
        activeSpace = space;
        searchWebsiteField.clear();
        usernameDisplayField.clear();
        passwordDisplayField.clear();
        newWebsiteField.clear();
        newUsernameField.clear();
        newPasswordField.clear();
        decryptedPasswordHolder = "";
        Clipboard.getSystemClipboard().clear();
        recommendationsPopup.hide();
        auditRecommendationsPopup.hide();
        currentPassField.clear();
        newPassField.clear();
        confirmPassField.clear();

        boolean isPersonal = space.equals("PERSONAL");
        boolean isCompany = space.equals("COMPANY");
        boolean isAccounts = space.equals("ACCOUNTS");
        boolean isPermissions = space.equals("PERMISSIONS");
        boolean isLog = space.equals("LOG");
        boolean isSettings = space.equals("SETTINGS");
        boolean isAdmin = "ADMIN".equalsIgnoreCase(userRole);

        // Every page a person can open is also checked by the server; this keeps the screen from
        // offering a page the server would refuse.
        if ((isAccounts || isPermissions || isLog) && !isAdmin) {
            switchSpace("PERSONAL");
            return;
        }

        boolean isVaultPage = isPersonal || isCompany;

        if (isVaultPage) {
            preloadSuggestions();
        }

        setPage(dashboardStatsBox, isVaultPage);
        setPage(mainContentBox, isVaultPage);
        setPage(accountsPageBox, isAccounts);
        setPage(permissionsPageBox, isPermissions);
        setPage(auditLogBox, isLog);
        setPage(changePasswordBox, isSettings);

        searchBox.setVisible(isVaultPage);
        searchBox.setManaged(isVaultPage);
        terminalBox.setVisible(false);
        terminalBox.setManaged(false);
        // A shared password belongs to the administrator who put it there, so only an
        // administrator gets the add box on the shared side.
        boolean canAddEntry = isPersonal || (isCompany && isAdmin);
        insertionBox.setVisible(canAddEntry);
        insertionBox.setManaged(canAddEntry);

        currentSpaceLabel.setText(isPersonal ? "My Vault"
                : isCompany ? "Company Vault"
                : isAccounts ? "Accounts"
                : isPermissions ? "Permissions"
                : isLog ? "Log"
                : "Settings");

        highlightNav(space);

        VBox page = isVaultPage ? mainContentBox
                : isAccounts ? accountsPageBox
                : isPermissions ? permissionsPageBox
                : isLog ? auditLogBox
                : changePasswordBox;
        playSmoothEntrance(page);

        if (isAccounts) {
            refreshAccounts();
        }
        if (isLog) {
            fetchLogs();
        }
    }

    private void setPage(Region page, boolean visible) {
        if (page == null) {
            return;
        }
        page.setVisible(visible);
        page.setManaged(visible);
    }

    private void fetchRecord() {
        String website = searchWebsiteField.getText().trim();
        if (website.isEmpty()) {
            return;
        }
        recommendationsPopup.hide();
        boolean companySpace = activeSpace.equals("COMPANY");
        new Thread(() -> {
            if (companySpace) {
                openSharedRecord(website);
                return;
            }
            try {
                String response = apiClient.request("GET_PERS," + userId + "," + website);
                if (!response.startsWith("FOUND,")) {
                    Platform.runLater(() -> showAlert("Not Found", "No password saved for this website.", false));
                    return;
                }
                String[] parts = response.split(",", -1);
                String encUser = parts.length > 1 ? parts[1] : "";
                String encPass = parts.length > 2 ? parts[2] : "";
                try {
                    String realUser = cipher.decrypt(encUser, vaultKeyBase64);
                    String decryptedPass = cipher.decrypt(encPass, vaultKeyBase64);
                    Platform.runLater(() -> showEntryOnScreen(website, realUser, decryptedPass));
                } catch (WrongPasswordException e) {
                    System.err.println("[DashboardController] Vault entry decryption failed for '" + website + "': wrong key or tampered payload");
                    Platform.runLater(() -> showEntryFailure());
                }
            } catch (ApiException e) {
                System.err.println("[DashboardController] Fetch record failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Fetch Error", e.getMessage()));
            }
        }, "vault-fetch-record-worker").start();
    }

    private void openSharedRecord(String website) {
        try {
            CompanyVaultClient.Result result = CompanyVaultClient.open(
                    apiClient, userId, departmentId, accountKeys, cipher, website);
            if (!result.isOk()) {
                Platform.runLater(() -> showRedAlert(result.getTitle(), result.getMessage()));
                return;
            }
            String realUser = result.getEntry().getUsername();
            String decryptedPass = result.getEntry().getPassword();
            Platform.runLater(() -> showEntryOnScreen(website, realUser, decryptedPass));
        } catch (ApiException e) {
            System.err.println("[DashboardController] Fetch shared record failed: " + e.getMessage());
            Platform.runLater(() -> showRedAlert("Fetch Error", e.getMessage()));
        }
    }

    private void showEntryOnScreen(String website, String realUser, String decryptedPass) {
        this.decryptedPasswordHolder = decryptedPass;
        usernameDisplayField.setText(realUser);
        passwordDisplayField.setText(this.decryptedPasswordHolder);
        if (activeSpace.equals("PERSONAL") || "ADMIN".equalsIgnoreCase(userRole)) {
            newWebsiteField.setText(website);
            newUsernameField.setText(realUser);
            newPasswordField.setText(this.decryptedPasswordHolder);
        }
        terminalBox.setVisible(true);
        terminalBox.setManaged(true);
        playSmoothEntrance(terminalBox);
    }

    private void showEntryFailure() {
        this.decryptedPasswordHolder = "";
        usernameDisplayField.clear();
        passwordDisplayField.clear();
        terminalBox.setVisible(false);
        terminalBox.setManaged(false);
        showRedAlert("Unlock Failed", "That password does not unlock this entry.");
    }

    /** Fills the password box with a fresh strong password at the length the person picked. */
    private void fillInAGeneratedPassword() {
        int length = 16;
        String choice = passwordLengthBox == null ? null : passwordLengthBox.getValue();
        if (choice != null) {
            String digits = choice.replaceAll("[^0-9]", "");
            if (!digits.isEmpty()) {
                length = Integer.parseInt(digits);
            }
        }
        newPasswordField.setText(PasswordGenerator.generate(length));
        newPasswordField.requestFocus();
        newPasswordField.positionCaret(newPasswordField.getText().length());
    }

    private void saveRecord() {
        String web = newWebsiteField.getText().trim();
        String user = newUsernameField.getText().trim();
        String pass = newPasswordField.getText();
        if (!isProtocolSafe(web) || !isProtocolSafe(user) || !isProtocolSafe(pass)) {
            showRedAlert("Security Block", "Invalid characters (commas/newlines) detected.");
            return;
        }
        if (web.isEmpty() || user.isEmpty() || pass.isEmpty()) {
            return;
        }
        boolean companySpace = activeSpace.equals("COMPANY");
        new Thread(() -> {
            if (companySpace) {
                saveCompanyRecord(web, user, pass);
            } else {
                savePersonalRecord(web, user, pass);
            }
        }, "vault-save-record-worker").start();
    }

    private void savePersonalRecord(String web, String user, String pass) {
        try {
            String encUser = cipher.encrypt(user, vaultKeyBase64);
            String encPass = cipher.encrypt(pass, vaultKeyBase64);
            String res = apiClient.request("SAVE_PERS," + userId + "," + web + "," + encUser + "," + encPass);
            Platform.runLater(() -> {
                if (res.startsWith("SUCCESS") || res.startsWith("UPDATED")) {
                    showAlert("Success", res.startsWith("UPDATED") ? "Password updated successfully." : "Password saved successfully.", false);
                    clearEntryFields();
                } else {
                    showRedAlert("Error", "Could not save the record.");
                }
            });
        } catch (ApiException e) {
            System.err.println("[DashboardController] Save record failed: " + e.getMessage());
            Platform.runLater(() -> showRedAlert("Save Error", e.getMessage()));
        } catch (Exception e) {
            System.err.println("[DashboardController] Encryption failed while saving record");
            Platform.runLater(() -> showRedAlert("Encryption Error", "Could not encrypt the entry before saving."));
        }
    }

    private void saveCompanyRecord(String web, String user, String pass) {
        try {
            CompanyVaultClient.Result result = CompanyVaultClient.save(
                    apiClient, userId, departmentId, accountKeys, cipher, web, user, pass);
            Platform.runLater(() -> {
                if (result.isOk()) {
                    showAlert("Success", result.getMessage(), false);
                    clearEntryFields();
                } else {
                    showRedAlert(result.getTitle(), result.getMessage());
                }
            });
        } catch (ApiException e) {
            System.err.println("[DashboardController] Save shared record failed: " + e.getMessage());
            Platform.runLater(() -> showRedAlert("Save Error", e.getMessage()));
        } catch (Exception e) {
            System.err.println("[DashboardController] Encryption failed while saving a shared record");
            Platform.runLater(() -> showRedAlert("Encryption Error", "Could not encrypt the entry before saving."));
        }
    }

    private void clearEntryFields() {
        newWebsiteField.clear();
        newUsernameField.clear();
        newPasswordField.clear();
        searchWebsiteField.clear();
        usernameDisplayField.clear();
        passwordDisplayField.clear();
        decryptedPasswordHolder = "";
        fetchDashboardStats();
        preloadSuggestions();
    }

    private void grantAccess() {
        String targetEmp = grantEmpIdField.getText().trim().toUpperCase();
        String web = grantWebsiteField.getText().trim();
        if (targetEmp.isEmpty() || web.isEmpty() || !isProtocolSafe(targetEmp) || !isProtocolSafe(web)) {
            return;
        }
        new Thread(() -> {
            try {
                CompanyVaultClient.Result result = CompanyVaultClient.grant(
                        apiClient, userId, departmentId, accountKeys, targetEmp, web);
                Platform.runLater(() -> {
                    if (result.isOk()) {
                        showAlert("Access Shared", result.getMessage(), false);
                        grantEmpIdField.clear();
                        grantWebsiteField.clear();
                        fetchDashboardStats();
                    } else {
                        showRedAlert(result.getTitle(), result.getMessage());
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Grant access failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Error", e.getMessage()));
            }
        }, "vault-grant-worker").start();
    }

    private void revokeAccess() {
        String targetEmp = grantEmpIdField.getText().trim().toUpperCase();
        String web = grantWebsiteField.getText().trim();
        if (targetEmp.isEmpty() || web.isEmpty() || !isProtocolSafe(targetEmp) || !isProtocolSafe(web)) {
            return;
        }
        new Thread(() -> {
            try {
                String response = apiClient.request("REVOKE," + targetEmp + "," + web);
                Platform.runLater(() -> {
                    if (response.startsWith("SUCCESS")) {
                        showAlert("Access Removed", "Access has been removed for " + targetEmp + ".", false);
                        grantEmpIdField.clear();
                        grantWebsiteField.clear();
                        fetchDashboardStats();
                    } else {
                        showAlert("Not Found", "No existing access found to remove.", true);
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Revoke access failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Error", e.getMessage()));
            }
        }, "vault-revoke-worker").start();
    }

    private void confirmAndDeleteEntry() {
        String website = searchWebsiteField.getText().trim();
        if (website.isEmpty()) {
            website = newWebsiteField.getText().trim();
        }
        if (website.isEmpty()) {
            showAlert("Nothing To Delete", "Search for a saved password first, then delete it.", true);
            return;
        }
        boolean companySpace = activeSpace.equals("COMPANY");
        if (!askToDelete(website, companySpace)) {
            return;
        }
        deleteEntry(website, companySpace);
    }

    /** A plain yes/no question. True only when the person picked Delete. */
    private boolean askToDelete(String website, boolean companySpace) {
        ButtonType deleteChoice = new ButtonType("Delete", ButtonBar.ButtonData.OK_DONE);
        Alert confirm = new Alert(Alert.AlertType.NONE,
                "Delete the saved password for \"" + website + "\"? "
                        + (companySpace
                        ? "Everyone who was given access to it loses it too."
                        : "This cannot be undone."),
                ButtonType.CANCEL, deleteChoice);
        Stage stage = (Stage) confirm.getDialogPane().getScene().getWindow();
        stage.initStyle(StageStyle.TRANSPARENT);
        DialogPane dialogPane = confirm.getDialogPane();
        dialogPane.getStyleClass().add("dialog-pane");
        Button deleteButton = (Button) dialogPane.lookupButton(deleteChoice);
        deleteButton.getStyleClass().add("btn-danger");
        Button cancelButton = (Button) dialogPane.lookupButton(ButtonType.CANCEL);
        cancelButton.getStyleClass().add("btn-secondary");
        dialogPane.getScene().setFill(null);
        return confirm.showAndWait().filter(choice -> choice == deleteChoice).isPresent();
    }

    private void deleteEntry(String website, boolean companySpace) {
        new Thread(() -> {
            try {
                String response = apiClient.request(
                        (companySpace ? "DELETE_COMP," : "DELETE_PERS,") + userId + "," + website);
                Platform.runLater(() -> {
                    if (response.startsWith("SUCCESS")) {
                        showAlert("Deleted", companySpace
                                ? "The shared password has been deleted."
                                : "The password has been deleted.", false);
                        clearEntryFields();
                    } else if (response.startsWith("NOT_FOUND")) {
                        showAlert("Not Found", "There is no saved password for that website.", true);
                    } else {
                        showRedAlert("Not Deleted", companySpace
                                ? "Only the person who saved this shared password, or an administrator, can delete it."
                                : "That password could not be deleted.");
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Delete entry failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Delete Error", e.getMessage()));
            }
        }, "vault-delete-worker").start();
    }

    private void submitPasswordChange() {
        String oldP = currentPassField.getText();
        String newP = newPassField.getText();
        String confP = confirmPassField.getText();
        if (oldP.isEmpty() || newP.isEmpty() || confP.isEmpty()) {
            return;
        }
        if (!newP.equals(confP)) {
            showAlert("Mismatch", "New passwords do not match.", true);
            return;
        }
        if (!isProtocolSafe(oldP) || !isProtocolSafe(newP)) {
            showRedAlert("Security Block", "Invalid characters detected in password.");
            return;
        }

        String oldKey = this.vaultKeyBase64;
        String previousWrappedAccountKey = accountKeys != null ? accountKeys.getWrappedPrivateKeyBase64() : "";
        submitPassChangeBtn.setDisable(true);
        currentPassField.setDisable(true);
        newPassField.setDisable(true);
        confirmPassField.setDisable(true);
        showAlert("Updating Password", "Checking your vault before changing your password...", false);

        List<DecryptedPersonalEntry> decryptedEntries = new ArrayList<>();
        try {
            new Thread(() -> {
                String statusMessage = null;
                boolean success = false;
                String newKey = "";
                String rewrappedAccountKey = "";
                String rewrappedPersonalVaultKey = "";
                try {
                    // One row, one write: the personal vault key and the account private key are
                    // both re-wrapped under the new password, and no entry is touched. That is why
                    // a password change works even while shared entries exist.
                    if (accountKeys == null || !accountKeys.isUnlocked()) {
                        statusMessage = "Nothing changed. Your secure key is locked, so your password "
                                + "cannot be re-protected right now. Sign out and sign in again.";
                        return;
                    }
                    try {
                        rewrappedAccountKey = accountKeys.rewrapForPassword(newP);
                        rewrappedPersonalVaultKey = accountKeys.rewrapPersonalVaultKeyForPassword(newP);
                    } catch (Exception e) {
                        System.err.println("[DashboardController] Keys could not be re-protected for the new password");
                        statusMessage = "Nothing changed. Your secure keys could not be prepared for the new password.";
                        return;
                    }

                    String updateResp = apiClient.request("UPDATE_PASS," + userId + "," + oldP + "," + newP
                            + "," + rewrappedAccountKey
                            + (rewrappedPersonalVaultKey == null || rewrappedPersonalVaultKey.isEmpty()
                            ? "" : "," + rewrappedPersonalVaultKey));
                    if (!updateResp.startsWith("SUCCESS")) {
                        statusMessage = "Your password was not changed, and nothing in your vault was touched.";
                        return;
                    }

                    success = true;
                    statusMessage = "Password changed successfully.";
                } catch (WrongPasswordException e) {
                    System.err.println("[DashboardController] Decrypting personal entries with current key failed during password change");
                    statusMessage = "Nothing changed. Current vault key could not unlock existing entries.";
                } catch (ApiException e) {
                    System.err.println("[DashboardController] Password change failed: " + e.getMessage());
                    statusMessage = "Nothing changed. " + e.getMessage();
                } catch (Exception e) {
                    System.err.println("[DashboardController] Unexpected error during password change");
                    statusMessage = "Nothing changed. An error occurred while updating your password.";
                } finally {
                    for (DecryptedPersonalEntry entry : decryptedEntries) {
                        entry.wipe();
                    }
                    decryptedEntries.clear();

                    final boolean finalSuccess = success;
                    final String finalMessage = statusMessage;
                    final String finalNewKey = newKey;
                    final String finalRewrappedKey = rewrappedAccountKey;
                    final String finalRewrappedPersonalVaultKey = rewrappedPersonalVaultKey;
                    Platform.runLater(() -> {
                        submitPassChangeBtn.setDisable(false);
                        currentPassField.setDisable(false);
                        newPassField.setDisable(false);
                        confirmPassField.setDisable(false);
                        if (finalSuccess) {
                            // The personal vault key is the same key; only its wrapping changed.
                            if (!finalRewrappedKey.isEmpty() && accountKeys != null) {
                                accountKeys.applyRewrappedPrivateKey(finalRewrappedKey);
                                accountKeys.applyRewrappedPersonalVaultKey(finalRewrappedPersonalVaultKey);
                            }
                            apiClient.setCurrentPassword(newP);
                            showAlert("Success", finalMessage, false);
                            currentPassField.clear();
                            newPassField.clear();
                            confirmPassField.clear();
                            switchSpace("PERSONAL");
                        } else {
                            showRedAlert("Password Not Changed", finalMessage);
                        }
                    });
                }
            }, "vault-change-pass-worker").start();
        } finally {
            for (DecryptedPersonalEntry entry : decryptedEntries) {
                entry.wipe();
            }
        }
    }

    private void toggleKillSwitch() {
        boolean nextPanicState = !isPanicActive;
        String action = nextPanicState ? "LOCK" : "UNLOCK";
        new Thread(() -> {
            try {
                String response = apiClient.request("PANIC," + userId + "," + action);
                Platform.runLater(() -> {
                    if (response.startsWith("SUCCESS")) {
                        isPanicActive = nextPanicState;
                        if (isPanicActive) {
                            panicBtn.setText("OPEN THE VAULT");
                            showRedAlert("VAULT FROZEN", "The whole vault is now frozen for every employee.");
                        } else {
                            panicBtn.setText("LOCK SYSTEM");
                            showAlert("Vault Open", "The vault is open again for everyone.", false);
                        }
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Kill switch toggle failed: " + e.getMessage());
                Platform.runLater(() -> showRedAlert("Lockdown Error", e.getMessage()));
            }
        }, "vault-panic-worker").start();
    }

    private void fetchDashboardStats() {
        new Thread(() -> {
            try {
                String response = apiClient.request("STATS," + userId + "," + (departmentId != null ? departmentId : "NONE"));
                if (response.startsWith("STATS,")) {
                    String[] parts = response.split(",", -1);
                    if (parts.length >= 3) {
                        int personal = Integer.parseInt(parts[1].trim());
                        int shared = Integer.parseInt(parts[2].trim());
                        Platform.runLater(() -> {
                            personalCountLabel.setText(String.valueOf(personal));
                            sharedCountLabel.setText(String.valueOf(shared));
                        });
                    }
                }
            } catch (ApiException | NumberFormatException e) {
                System.err.println("[DashboardController] Failed loading dashboard stats: " + e.getMessage());
            }
        }, "vault-stats-worker").start();
    }

    private void fetchLogs() {
        auditLogArea.setText("Fetching logs securely from server...");
        new Thread(() -> {
            try {
                String response = apiClient.request("GET_LOGS," + userId);
                Platform.runLater(() -> {
                    if (response.startsWith("LOGS,")) {
                        String logData = response.substring(5).replace(";;", "\n");
                        auditLogArea.setText(logData);
                        auditLogArea.setScrollTop(Double.MAX_VALUE);
                    } else {
                        auditLogArea.setText("Could not retrieve audit logs.");
                    }
                });
            } catch (ApiException e) {
                System.err.println("[DashboardController] Failed fetching logs: " + e.getMessage());
                Platform.runLater(() -> {
                    auditLogArea.setText(e.getMessage());
                    showRedAlert("Audit Log Error", e.getMessage());
                });
            }
        }, "vault-logs-worker").start();
    }

    private void showAlert(String title, String content, boolean isError) {
        if (mainContentBox.getScene() != null) {
            mainContentBox.getScene().getRoot().setEffect(new GaussianBlur(8));
        }
        Alert alert = new Alert(Alert.AlertType.NONE, content, ButtonType.OK);
        alert.setTitle(title);
        Stage stage = (Stage) alert.getDialogPane().getScene().getWindow();
        stage.initStyle(StageStyle.TRANSPARENT);
        DialogPane dialogPane = alert.getDialogPane();
        if (isError) {
            dialogPane.getStyleClass().add("dialog-error");
        }
        alert.showAndWait();
        if (mainContentBox.getScene() != null) {
            mainContentBox.getScene().getRoot().setEffect(null);
        }
    }

    private void showRedAlert(String title, String content) {
        showAlert(title, content, true);
    }

    private void copyToClipboard(String text, boolean isSensitive) {
        if (text == null || text.isEmpty()) {
            return;
        }
        ClipboardContent content = new ClipboardContent();
        content.putString(text);
        Clipboard.getSystemClipboard().setContent(content);
        Button targetBtn = isSensitive ? injectBtn : copyUserBtn;
        String originalText = isSensitive ? "Copy Password" : "Copy Username";
        targetBtn.setText("COPIED!");
        if (!targetBtn.getStyleClass().contains("copied")) {
            targetBtn.getStyleClass().add("copied");
        }
        PauseTransition pause = new PauseTransition(Duration.seconds(isSensitive ? 3 : 1.5));
        pause.setOnFinished(e -> {
            if (isSensitive) {
                Clipboard.getSystemClipboard().clear();
            }
            targetBtn.setText(originalText);
            targetBtn.getStyleClass().remove("copied");
        });
        pause.play();
    }

    private void logout() {
        try {
            if (ghostTimer != null) {
                ghostTimer.stop();
            }
            clearSensitiveData();
            vaultKeyBase64 = "";
            departmentId = null;
            if (apiClient != null) {
                apiClient.close();
            }
            Stage stage = (Stage) logoutBtn.getScene().getWindow();
            double height = WindowChrome.heightWithBar(MainApp.LOGIN_HEIGHT);
            Scene loginScene = new Scene(WindowChrome.wrap(stage,
                    new FXMLLoader(getClass().getResource("LoginView.fxml")).load()),
                    MainApp.LOGIN_WIDTH, height);
            stage.setScene(loginScene);
            stage.setMinWidth(MainApp.LOGIN_WIDTH);
            stage.setMinHeight(height);
            stage.setWidth(MainApp.LOGIN_WIDTH);
            stage.setHeight(height);
            stage.centerOnScreen();
            stage.setTitle("Cyber Vault Login");
        } catch (Exception e) {
            System.err.println("[DashboardController] Logout failed: " + e.getMessage());
            showRedAlert("Logout Error", "Could not return to the login screen cleanly.");
        }
    }

    public static class AuditRecord {
        private final String id;
        private final String name;
        private final String time;

        public AuditRecord(String id, String name, String time) {
            this.id = id;
            this.name = name;
            this.time = time;
        }

        public String getId() {
            return id;
        }

        public String getName() {
            return name;
        }

        public String getTime() {
            return time;
        }
    }
}