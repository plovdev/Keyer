package org.plovdev.keyer.exceptions;

import org.plovdev.keyer.Platform;

/**
 * Thrown when the current operating system has no Keyer backend.
 * <p>
 * Carries the unsupported {@link Platform} when it is known.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.5
 */
public class PlatformNotSupportedException extends KeyerException {
    /**
     * The platform that is not supported, or {@code null} if not specified.
     */
    private final Platform platform;

    /**
     * Constructs a new PlatformNotSupportedException with the specified detail message and platform.
     *
     * @param message  the detail message
     * @param platform the unsupported platform
     */
    public PlatformNotSupportedException(String message, Platform platform) {
        super(message);
        this.platform = platform;
    }

    /**
     * Constructs a new PlatformNotSupportedException with the specified detail message, cause, and platform.
     *
     * @param message  the detail message
     * @param cause    the underlying cause
     * @param platform the unsupported platform
     */
    public PlatformNotSupportedException(String message, Throwable cause, Platform platform) {
        super(message, cause);
        this.platform = platform;
    }

    /**
     * Returns the platform that is not supported.
     *
     * @return the unsupported platform, or {@code null} if it was not specified
     */
    public Platform getPlatform() {
        return platform;
    }
}