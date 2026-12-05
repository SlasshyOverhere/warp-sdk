package io.warpsdk;

public class WarpException extends RuntimeException {
    public WarpException(String message) {
        super(message);
    }

    public WarpException(String message, Throwable cause) {
        super(message, cause);
    }
}
