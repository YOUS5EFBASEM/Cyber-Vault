package vault.client;

import javafx.geometry.Point2D;
import javafx.geometry.Rectangle2D;
import javafx.scene.Cursor;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.input.MouseButton;
import javafx.scene.input.MouseEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.shape.SVGPath;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;

import java.net.URL;

/**
 * The app draws its own title bar: the mark and the app name on the left, minimise, maximise and
 * close on the right. The bar is also the place to drag the window from, and a double click on it
 * maximises or restores.
 *
 * <p>The window is undecorated, so the frame the operating system would normally draw is gone. Two
 * things have to be put back by hand: the window edges, which this class makes draggable again, and
 * the close button, which sends the same close request the system frame would.</p>
 */
public final class WindowChrome {

    /** Height of the bar, so callers can grow the scene by exactly this much. */
    public static final double BAR_HEIGHT = 40.0;

    private static final double RESIZE_MARGIN = 5.0;
    private static final String MARK = "images/mark-256.png";

    private static final int NORTH = 1;
    private static final int SOUTH = 2;
    private static final int WEST = 4;
    private static final int EAST = 8;

    private final Stage stage;
    private final Button maximiseButton;
    private final SVGPath maximiseGlyph;

    private Region shell;
    private Rectangle2D restoreBounds;
    private double dragOffsetX;
    private double dragOffsetY;
    private boolean dragging;

    private int resizeEdge;
    private Rectangle2D resizeStart;
    private Point2D pressPoint;

    private WindowChrome(Stage stage) {
        this.stage = stage;
        this.maximiseGlyph = new SVGPath();
        this.maximiseGlyph.getStyleClass().add("window-glyph");
        this.maximiseGlyph.setContent(MAXIMISE_SHAPE);
        this.maximiseButton = windowButton(maximiseGlyph, "window-btn", "Maximise");
    }

    private static final String MAXIMISE_SHAPE = "M4.5 4.5h11v11h-11z";
    private static final String RESTORE_SHAPE = "M7 4.5h8.5V13 M4.5 7h8.5v8.5h-8.5z";

    /**
     * Wraps a screen's root in the title bar. Call this for every scene the app puts on its window.
     */
    public static Parent wrap(Stage stage, Parent content) {
        return new WindowChrome(stage).build(content);
    }

    /** The scene height that keeps a screen's content at its own height once the bar is added. */
    public static double heightWithBar(double contentHeight) {
        return contentHeight + BAR_HEIGHT;
    }

    private Parent build(Parent content) {
        HBox bar = buildBar();

        VBox box = new VBox(bar, content);
        VBox.setVgrow(content, Priority.ALWAYS);
        box.getStyleClass().add("window-shell");
        // Each screen carries the stylesheet on its own root, which does not reach this bar, so the
        // bar's root carries it too. The same sheet twice is harmless: the rules are identical.
        URL stylesheet = WindowChrome.class.getResource("vault.css");
        if (stylesheet != null) {
            box.getStylesheets().add(stylesheet.toExternalForm());
        }
        this.shell = box;

        drag(bar);
        resize();
        return box;
    }

    private HBox buildBar() {
        ImageView mark = new ImageView(markImage());
        mark.setFitWidth(18.0);
        mark.setFitHeight(18.0);
        mark.setPreserveRatio(true);
        mark.setSmooth(true);

        Label name = new Label("Cyber Vault");
        name.getStyleClass().add("window-title");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        SVGPath minimiseGlyph = new SVGPath();
        minimiseGlyph.getStyleClass().add("window-glyph");
        minimiseGlyph.setContent("M4 10h12");
        Button minimiseButton = windowButton(minimiseGlyph, "window-btn", "Minimise");
        minimiseButton.setOnAction(event -> stage.setIconified(true));

        maximiseButton.setOnAction(event -> toggleMaximise());

        SVGPath closeGlyph = new SVGPath();
        closeGlyph.getStyleClass().add("window-glyph");
        closeGlyph.setContent("M5 5l10 10 M15 5L5 15");
        Button closeButton = windowButton(closeGlyph, "window-btn-close", "Close");
        closeButton.setOnAction(event -> requestClose());

        HBox bar = new HBox(mark, name, spacer, minimiseButton, maximiseButton, closeButton);
        bar.getStyleClass().add("window-bar");
        return bar;
    }

    private Button windowButton(SVGPath glyph, String styleClass, String accessibleText) {
        Button button = new Button();
        button.setGraphic(glyph);
        button.getStyleClass().addAll("window-btn", styleClass);
        button.setFocusTraversable(false);
        button.setAccessibleText(accessibleText);
        return button;
    }

    private static Image markImage() {
        URL mark = WindowChrome.class.getResource(MARK);
        if (mark == null) {
            System.err.println("[WindowChrome] Title bar mark not found on the classpath: " + MARK);
            return null;
        }
        return new Image(mark.toExternalForm());
    }

    // ---- dragging and maximising -------------------------------------------------------------

    private void drag(HBox bar) {
        bar.setOnMousePressed(event -> {
            if (event.getButton() != MouseButton.PRIMARY) {
                dragging = false;
                return;
            }
            dragging = true;
            dragOffsetX = event.getScreenX() - stage.getX();
            dragOffsetY = event.getScreenY() - stage.getY();
        });
        bar.setOnMouseDragged(event -> {
            if (!dragging || !event.isPrimaryButtonDown()) {
                return;
            }
            if (restoreBounds != null) {
                return; // a maximised window stays put until it is restored
            }
            stage.setX(event.getScreenX() - dragOffsetX);
            stage.setY(event.getScreenY() - dragOffsetY);
        });
        bar.setOnMouseReleased(event -> dragging = false);
        bar.setOnMouseClicked(event -> {
            if (event.getButton() == MouseButton.PRIMARY && event.getClickCount() == 2) {
                toggleMaximise();
            }
        });
    }

    private void toggleMaximise() {
        if (restoreBounds != null) {
            stage.setX(restoreBounds.getMinX());
            stage.setY(restoreBounds.getMinY());
            stage.setWidth(restoreBounds.getWidth());
            stage.setHeight(restoreBounds.getHeight());
            restoreBounds = null;
            maximiseGlyph.setContent(MAXIMISE_SHAPE);
            maximiseButton.setAccessibleText("Maximise");
        } else {
            restoreBounds = new Rectangle2D(stage.getX(), stage.getY(), stage.getWidth(), stage.getHeight());
            Rectangle2D visible = screenFor().getVisualBounds();
            stage.setX(visible.getMinX());
            stage.setY(visible.getMinY());
            stage.setWidth(visible.getWidth());
            stage.setHeight(visible.getHeight());
            maximiseGlyph.setContent(RESTORE_SHAPE);
            maximiseButton.setAccessibleText("Restore");
        }
    }

    private Screen screenFor() {
        Screen screen = Screen.getScreensForRectangle(stage.getX(), stage.getY(), stage.getWidth(), stage.getHeight())
                .stream().findFirst().orElse(null);
        return screen != null ? screen : Screen.getPrimary();
    }

    private void requestClose() {
        WindowEvent close = new WindowEvent(stage, WindowEvent.WINDOW_CLOSE_REQUEST);
        stage.fireEvent(close);
        if (!close.isConsumed()) {
            stage.close();
        }
    }

    // ---- resizing from the edges -------------------------------------------------------------

    private void resize() {
        shell.addEventFilter(MouseEvent.MOUSE_MOVED, this::trackCursor);
        shell.addEventFilter(MouseEvent.MOUSE_PRESSED, this::startResize);
        shell.addEventFilter(MouseEvent.MOUSE_DRAGGED, this::resizeTo);
        shell.addEventFilter(MouseEvent.MOUSE_RELEASED, event -> {
            resizeEdge = 0;
            resizeStart = null;
        });
    }

    private int edgeAt(double x, double y) {
        double width = shell.getWidth();
        double height = shell.getHeight();
        int edge = 0;
        if (x <= RESIZE_MARGIN) {
            edge |= WEST;
        } else if (x >= width - RESIZE_MARGIN) {
            edge |= EAST;
        }
        if (y <= RESIZE_MARGIN) {
            edge |= NORTH;
        } else if (y >= height - RESIZE_MARGIN) {
            edge |= SOUTH;
        }
        return edge;
    }

    private void trackCursor(MouseEvent event) {
        if (resizeEdge != 0 || event.isPrimaryButtonDown()) {
            return;
        }
        shell.setCursor(cursorFor(edgeAt(event.getX(), event.getY())));
    }

    private static Cursor cursorFor(int edge) {
        switch (edge) {
            case NORTH:
                return Cursor.N_RESIZE;
            case SOUTH:
                return Cursor.S_RESIZE;
            case WEST:
                return Cursor.W_RESIZE;
            case EAST:
                return Cursor.E_RESIZE;
            case NORTH | WEST:
                return Cursor.NW_RESIZE;
            case NORTH | EAST:
                return Cursor.NE_RESIZE;
            case SOUTH | WEST:
                return Cursor.SW_RESIZE;
            case SOUTH | EAST:
                return Cursor.SE_RESIZE;
            default:
                return Cursor.DEFAULT;
        }
    }

    private void startResize(MouseEvent event) {
        if (event.getButton() != MouseButton.PRIMARY || restoreBounds != null) {
            return;
        }
        int edge = edgeAt(event.getX(), event.getY());
        if (edge == 0) {
            return;
        }
        resizeEdge = edge;
        resizeStart = new Rectangle2D(stage.getX(), stage.getY(), stage.getWidth(), stage.getHeight());
        pressPoint = new Point2D(event.getScreenX(), event.getScreenY());
        event.consume();
    }

    private void resizeTo(MouseEvent event) {
        if (resizeEdge == 0 || resizeStart == null) {
            return;
        }
        double dx = event.getScreenX() - pressPoint.getX();
        double dy = event.getScreenY() - pressPoint.getY();

        double minWidth = Math.max(stage.getMinWidth(), 320.0);
        double minHeight = Math.max(stage.getMinHeight(), 240.0);

        double x = resizeStart.getMinX();
        double y = resizeStart.getMinY();
        double width = resizeStart.getWidth();
        double height = resizeStart.getHeight();

        if ((resizeEdge & EAST) != 0) {
            width = Math.max(minWidth, resizeStart.getWidth() + dx);
        }
        if ((resizeEdge & SOUTH) != 0) {
            height = Math.max(minHeight, resizeStart.getHeight() + dy);
        }
        if ((resizeEdge & WEST) != 0) {
            width = Math.max(minWidth, resizeStart.getWidth() - dx);
            x = resizeStart.getMinX() + (resizeStart.getWidth() - width);
        }
        if ((resizeEdge & NORTH) != 0) {
            height = Math.max(minHeight, resizeStart.getHeight() - dy);
            y = resizeStart.getMinY() + (resizeStart.getHeight() - height);
        }

        stage.setX(x);
        stage.setY(y);
        stage.setWidth(width);
        stage.setHeight(height);
        event.consume();
    }
}
