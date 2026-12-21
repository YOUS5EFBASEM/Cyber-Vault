package vault.client;

import javafx.animation.FadeTransition;
import javafx.animation.Interpolator;
import javafx.animation.ScaleTransition;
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
import javafx.util.Duration;
import vault.client.ApiClient.ApiException;

public class RegisterController {

    private static final int MIN_PASSWORD_LENGTH = 8;

    @FXML private VBox registerBox;
    @FXML private TextField firstNameField;
    @FXML private TextField fatherNameField;
    @FXML private TextField familyNameField;
    @FXML private TextField employeeIdField;
    @FXML private PasswordField passwordField;
    @FXML private PasswordField confirmPasswordField;
    @FXML private Button registerBtn;
    @FXML private Button backToLoginBtn;

    @FXML
    public void initialize() {
        if (registerBox != null) {
            FadeTransition fade = new FadeTransition(Duration.millis(300), registerBox);
            fade.setFromValue(0.0);
            fade.setToValue(1.0);
            fade.play();
        }

        setupHoverEffects();

        registerBtn.setOnAction(e -> handleRegister());
        backToLoginBtn.setOnAction(e -> navigateToLogin());
    }

    private void handleRegister() {
        String firstName = firstNameField.getText().trim();
        String fatherName = fatherNameField.getText().trim();
        String familyName = familyNameField.getText().trim();
        String password = passwordField.getText();
        String confirmPassword = confirmPasswordField.getText();

        if (firstName.isEmpty() || fatherName.isEmpty() || familyName.isEmpty()) {
            showAlert("Missing Information",
                    "Please fill in your first name, your father's name and your family name.", true);
            return;
        }

        if (password.isEmpty() || confirmPassword.isEmpty()) {
            showAlert("Missing Information", "Please fill in your password and confirm it.", true);
            return;
        }

        String fullName = firstName + " " + fatherName + " " + familyName;
        String chosenEmployeeId = employeeIdField.getText().trim();
        if (!chosenEmployeeId.isEmpty() && !isFourDigits(chosenEmployeeId)) {
            showAlert("Check the Employee ID",
                    "An employee id has to be exactly four digits, or you can leave it empty and we pick one.", true);
            return;
        }

        if (password.length() < MIN_PASSWORD_LENGTH) {
            showAlert("Weak Password", "Your password must be at least 8 characters.", true);
            return;
        }

        if (!password.equals(confirmPassword)) {
            showAlert("Password Mismatch", "Passwords do not match.", true);
            return;
        }

        if (hasDisallowedChars(fullName) || hasDisallowedChars(password)) {
            showAlert("Invalid Input", "Commas and line breaks are not allowed.", true);
            return;
        }

        registerBtn.setDisable(true);
        backToLoginBtn.setDisable(true);
        registerBtn.setText("CREATING ACCOUNT...");

        new Thread(() -> {
            try (ApiClient client = new ApiClient()) {
                String response = client.request(chosenEmployeeId.isEmpty()
                        ? "REGISTER," + password + "," + fullName
                        : "REGISTER," + password + "," + fullName + "," + chosenEmployeeId);
                Platform.runLater(() -> {
                    registerBtn.setDisable(false);
                    backToLoginBtn.setDisable(false);
                    registerBtn.setText("CREATE ACCOUNT");
                    if (response.startsWith("SUCCESS,")) {
                        String empId = response.substring("SUCCESS,".length()).trim();
                        clearFields();
                        showAlert("Account Created",
                                "Your ID is: " + empId + ". If this vault already had an account, an "
                                        + "administrator has to activate yours before you can sign in.", false);
                        navigateToLogin();
                    } else {
                        showAlert("Registration Failed",
                                "Those details were not accepted. Use a name and password without commas or line breaks.",
                                true);
                    }
                });
            } catch (ApiException e) {
                System.err.println("[RegisterController] Registration failed: " + e.getMessage());
                Platform.runLater(() -> {
                    registerBtn.setDisable(false);
                    backToLoginBtn.setDisable(false);
                    registerBtn.setText("CREATE ACCOUNT");
                    showAlert("Registration Error", e.getMessage(), true);
                });
            } catch (Exception e) {
                System.err.println("[RegisterController] Unexpected registration error: " + e.getMessage());
                Platform.runLater(() -> {
                    registerBtn.setDisable(false);
                    backToLoginBtn.setDisable(false);
                    registerBtn.setText("CREATE ACCOUNT");
                    showAlert("Connection Error", "Unable to complete registration right now.", true);
                });
            }
        }, "vault-register-worker").start();
    }

    private void navigateToLogin() {
        try {
            clearFields();
            Parent root = FXMLLoader.load(getClass().getResource("LoginView.fxml"));
            Stage stage = (Stage) backToLoginBtn.getScene().getWindow();
            double height = WindowChrome.heightWithBar(MainApp.LOGIN_HEIGHT);
            stage.setScene(new Scene(WindowChrome.wrap(stage, root), MainApp.LOGIN_WIDTH, height));
            stage.setMinWidth(MainApp.LOGIN_WIDTH);
            stage.setMinHeight(height);
            stage.setWidth(MainApp.LOGIN_WIDTH);
            stage.setHeight(height);
            stage.centerOnScreen();
            stage.setTitle("Cyber Vault - Secure Access Terminal");
        } catch (Exception e) {
            System.err.println("[RegisterController] Failed to return to login view: " + e.getMessage());
            showAlert("Navigation Error", "Unable to return to the sign-in screen.", true);
        }
    }

    private static boolean isFourDigits(String value) {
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

    private void clearFields() {
        firstNameField.clear();
        employeeIdField.clear();
        fatherNameField.clear();
        familyNameField.clear();
        passwordField.clear();
        confirmPasswordField.clear();
    }

    private boolean hasDisallowedChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ',' || c == '\n' || c == '\r' || Character.isISOControl(c)) {
                return true;
            }
        }
        return false;
    }

    private void setupHoverEffects() {
        applyGentlePress(registerBtn);
        applyGentlePress(backToLoginBtn);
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