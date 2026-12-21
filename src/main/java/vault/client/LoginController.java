package vault.client;

import javafx.animation.FadeTransition;
import javafx.animation.Interpolator;
import javafx.animation.ScaleTransition;
import javafx.animation.ParallelTransition;
import javafx.animation.PauseTransition;
import javafx.animation.TranslateTransition;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.DialogPane;
import javafx.scene.control.PasswordField;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import javafx.stage.WindowEvent;
import javafx.util.Duration;
import vault.client.ApiClient.ApiException;
import vault.core.EmployeeId;
import vault.security.AccountKeyManager;
import vault.security.AESCipher;


public class LoginController {

    @FXML private VBox empBox;

    @FXML private TextField empIdField;
    @FXML private PasswordField empPassField;
    @FXML private Button empLoginBtn;
    @FXML private Button registerBtn;

    private final ApiClient apiClient = new ApiClient();

    private int failedLoginAttempts = 0;
    private boolean handedOffToDashboard = false;

    @FXML
    public void initialize() {
        setupPremiumHoverEffects();
        setupFocusBorders();
        empLoginBtn.setDefaultButton(true);

        // One way in for everyone: the server decides what this account is allowed to see.
        empLoginBtn.setOnAction(e -> handleEmployeeLogin());

        registerBtn.setOnAction(e -> navigateToRegister());

        Platform.runLater(() -> {
            if (empLoginBtn.getScene() != null && empLoginBtn.getScene().getWindow() != null) {
                playScreenEntrance(empLoginBtn.getScene().getRoot());
                empLoginBtn.getScene().getWindow().addEventFilter(WindowEvent.WINDOW_CLOSE_REQUEST, event -> {
                    if (!handedOffToDashboard) {
                        apiClient.close();
                    }
                });
            }
        });
    }

    private void setupFocusBorders() {
        applyInputFocusBorder(empIdField);
        applyInputFocusBorder(empPassField);
    }

    private void applyInputFocusBorder(TextField field) {
        // The focus ring comes from the stylesheet now, so nothing is set here.
    }

    private void playScreenEntrance(Parent root) {
        if (root == null) {
            return;
        }
        root.setOpacity(0.0);
        root.setTranslateY(4.0);
        FadeTransition fade = new FadeTransition(Duration.millis(180), root);
        fade.setFromValue(0.0);
        fade.setToValue(1.0);
        fade.setInterpolator(Interpolator.EASE_OUT);

        TranslateTransition rise = new TranslateTransition(Duration.millis(180), root);
        rise.setFromY(4.0);
        rise.setToY(0.0);
        rise.setInterpolator(Interpolator.EASE_OUT);

        ParallelTransition entrance = new ParallelTransition(fade, rise);
        entrance.play();
    }

    /**
     * Employees type four digits; the account itself keeps the EMP-#### form. Nothing is sent until
     * the digits are accepted, so a mistyped id never reaches the server.
     */
    private void handleEmployeeLogin() {
        final String canonicalId;
        try {
            canonicalId = EmployeeId.fromFourDigits(empIdField.getText());
        } catch (IllegalArgumentException ex) {
            showAlert("Invalid Employee ID", "Enter a 4-digit employee ID (for example, 3142).", true);
            return;
        }
        handleLogin(canonicalId, empPassField.getText());
    }

    private void handleLogin(String id, String rawPass) {
        if (id.isEmpty() || rawPass.isEmpty()) {
            showAlert("Missing Information", "Please enter ID and Password.", true);
            return;
        }

        empLoginBtn.setDisable(true);
        empLoginBtn.setText("Authenticating...");

        new Thread(() -> {
            try {
                String role = apiClient.login(id, rawPass);
                String authenticatedId = apiClient.getAuthenticatedUserId();
                // The old key is only needed to move entries written before the account had its own
                // personal vault key. It is null on a computer without the old salt file.
                String legacyKeyBase64 = PersonalVaultMigration.legacyKeyOrNull(rawPass);
                AccountKeyManager accountKeys = prepareAccountKeys(rawPass);
                PersonalVaultMigration.Outcome vaultKey = PersonalVaultMigration.ensureVaultKey(
                        apiClient, authenticatedId != null ? authenticatedId : id, rawPass,
                        accountKeys, new AESCipher(), legacyKeyBase64);
                String derivedVaultKeyBase64 = vaultKey.getVaultKeyBase64() != null
                        ? vaultKey.getVaultKeyBase64()
                        : legacyKeyBase64;
                if (vaultKey.getProblem() != null) {
                    System.err.println("[LoginController] Personal vault key move: " + vaultKey.getProblem());
                }
                Platform.runLater(() -> {
                    resetButtonText();
                    empLoginBtn.setDisable(false);
                    failedLoginAttempts = 0;
                    switchToDashboard(authenticatedId != null ? authenticatedId : id, role, derivedVaultKeyBase64, accountKeys);
                });
            } catch (ApiException e) {
                System.err.println("[LoginController] Login failed: " + e.getMessage());
                Platform.runLater(() -> {
                    resetButtonText();
                    empLoginBtn.setDisable(false);
                    failedLoginAttempts++;
                    if (failedLoginAttempts >= 3) {
                        applyTarpitPenalty();
                    } else {
                        showAlert("Sign In", e.getMessage(), true);
                    }
                    clearPasswords();
                });
            } catch (Exception e) {
                System.err.println("[LoginController] Unexpected login error: " + e.getMessage());
                Platform.runLater(() -> {
                    resetButtonText();
                    empLoginBtn.setDisable(false);
                    showAlert("Connection Error", "The vault server is not running. Start it on this computer, then sign in again.", true);
                    clearPasswords();
                });
            }
        }, "vault-login-worker").start();
    }

    /**
     * Prepares the account key material that shared company entries need. A failure here must not
     * block personal passwords, so the dashboard opens with the shared vault closed and says why.
     */
    private AccountKeyManager prepareAccountKeys(String rawPass) {
        try {
            return KeyMaterialBootstrap.prepare(apiClient, rawPass);
        } catch (Exception e) {
            System.err.println("[LoginController] Account key material could not be prepared: " + e.getMessage());
            return null;
        }
    }

    private void navigateToRegister() {
        try {
            Parent root = FXMLLoader.load(getClass().getResource("RegisterView.fxml"));
            Stage stage = (Stage) registerBtn.getScene().getWindow();
            stage.setScene(new Scene(WindowChrome.wrap(stage, root), 520, WindowChrome.heightWithBar(700)));
        } catch (Exception e) {
            e.printStackTrace();
            showAlert("Navigation Error", "Unable to open the registration screen.", true);
        }
    }

    private void applyTarpitPenalty() {
        empLoginBtn.setDisable(true);
        empLoginBtn.setText("PLEASE WAIT...");
        PauseTransition penalty = new PauseTransition(Duration.seconds(failedLoginAttempts * 2));
        penalty.setOnFinished(ev -> {
            empLoginBtn.setDisable(false);
            resetButtonText();
        });
        penalty.play();
    }

    private void switchToDashboard(String empId, String role, String vaultKeyBase64, AccountKeyManager accountKeys) {
        try {
            FXMLLoader loader = new FXMLLoader(getClass().getResource("DashboardView.fxml"));
            Parent root = loader.load();
            DashboardController controller = loader.getController();
            handedOffToDashboard = true;
            controller.initSession(empId, apiClient, role, vaultKeyBase64, accountKeys);
            clearPasswords();

            Stage stage = (Stage) empLoginBtn.getScene().getWindow();
            double height = WindowChrome.heightWithBar(MainApp.DASHBOARD_HEIGHT);
            Scene dashboardScene = new Scene(WindowChrome.wrap(stage, root), MainApp.DASHBOARD_WIDTH, height);
            stage.setScene(dashboardScene);
            stage.setMinWidth(MainApp.DASHBOARD_WIDTH);
            stage.setMinHeight(height);
            stage.setWidth(MainApp.DASHBOARD_WIDTH);
            stage.setHeight(height);
            stage.centerOnScreen();
            stage.show();
        } catch (Exception e) {
            handedOffToDashboard = false;
            System.err.println("[LoginController] Failed to open dashboard: " + e.getMessage());
            showAlert("Dashboard Error", "Unable to load the dashboard view.", true);
        }
    }

    private void clearPasswords() {
        empPassField.clear();
    }

    private void resetButtonText() {
        empLoginBtn.setText("SIGN IN");
    }

    private void setupPremiumHoverEffects() {
        applyGentlePress(empLoginBtn);
        applyGentlePress(registerBtn);
    }

    private void applyGentlePress(Button btn) {
        if (btn == null) {
            return;
        }
        btn.setOnMousePressed(e -> scaleButton(btn, 0.975));
        btn.setOnMouseReleased(e -> scaleButton(btn, 1.0));
    }

    private void scaleButton(Button btn, double factor) {
        ScaleTransition press = new ScaleTransition(Duration.millis(90), btn);
        press.setToX(factor);
        press.setToY(factor);
        press.setInterpolator(Interpolator.EASE_OUT);
        press.play();
    }

    private void playFadeInAnimation(VBox box) {
        FadeTransition fade = new FadeTransition(Duration.millis(160), box);
        fade.setFromValue(0.0);
        fade.setToValue(1.0);
        fade.setInterpolator(Interpolator.EASE_OUT);
        fade.play();
    }

    private void showAlert(String title, String content, boolean isError) {
        Alert alert = new Alert(Alert.AlertType.NONE, content, ButtonType.OK);
        alert.setTitle(title);
        Stage stage = (Stage) alert.getDialogPane().getScene().getWindow();
        stage.initStyle(StageStyle.TRANSPARENT);
        DialogPane dialogPane = alert.getDialogPane();
        if (isError) {
            dialogPane.getStyleClass().add("dialog-error");
        }
        dialogPane.getScene().setFill(null);
        alert.showAndWait();
    }
}