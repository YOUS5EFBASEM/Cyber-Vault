package vault.client;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import vault.security.AESCipher;

import java.io.IOException;
import java.net.URL;

public class MainApp extends Application {

    public static final double LOGIN_WIDTH = 900;
    public static final double LOGIN_HEIGHT = 620;
    public static final double DASHBOARD_WIDTH = 1100.0;
    public static final double DASHBOARD_HEIGHT = 720.0;

    @Override
    public void start(Stage primaryStage) {
        try {
            AESCipher.ensureSaltExists();

            URL fxmlLocation = getClass().getResource("LoginView.fxml");
            if (fxmlLocation == null) {
                throw new IllegalStateException("LoginView.fxml not found on classpath");
            }

            FXMLLoader loader = new FXMLLoader(fxmlLocation);
            Parent root = loader.load();
            primaryStage.initStyle(StageStyle.UNDECORATED);
            Scene scene = new Scene(WindowChrome.wrap(primaryStage, root),
                    LOGIN_WIDTH, WindowChrome.heightWithBar(LOGIN_HEIGHT));

            primaryStage.setTitle("Cyber Vault - Secure Access Terminal");
            primaryStage.setMinWidth(LOGIN_WIDTH);
            primaryStage.setMinHeight(WindowChrome.heightWithBar(LOGIN_HEIGHT));
            primaryStage.setResizable(true);
            primaryStage.setScene(scene);
            Branding.applyWindowIcon(primaryStage);

            primaryStage.setOnCloseRequest(event -> {
                Platform.exit();
                System.exit(0);
            });

            primaryStage.show();
        } catch (IOException | IllegalStateException e) {
            System.err.println("[!] Critical Boot Error: Unable to load the Login Interface: " + e.getMessage());
            Platform.exit();
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}