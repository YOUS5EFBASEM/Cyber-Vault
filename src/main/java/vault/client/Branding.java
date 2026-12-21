package vault.client;

import javafx.scene.image.Image;
import javafx.stage.Stage;

import java.net.URL;

/** The Cyber Vault mark, loaded from the project resources so every window carries it. */
public final class Branding {

    /** Small sizes first: the simple artwork stays readable where the detailed mark turns to mush. */
    private static final String[] WINDOW_MARKS = {
            "images/mark-16.png",
            "images/mark-32.png",
            "images/mark-64.png"
    };

    private Branding() {
    }

    public static void applyWindowIcon(Stage stage) {
        if (stage == null) {
            return;
        }
        for (String path : WINDOW_MARKS) {
            URL mark = Branding.class.getResource(path);
            if (mark == null) {
                System.err.println("[Branding] Window mark not found on the classpath: " + path);
                continue;
            }
            stage.getIcons().add(new Image(mark.toExternalForm()));
        }
    }
}
