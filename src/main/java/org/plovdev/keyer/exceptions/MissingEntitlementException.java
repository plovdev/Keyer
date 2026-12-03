package org.plovdev.keyer.exceptions;

/**
 * Thrown when the application lacks the required entitlements to access Keychain features.
 *
 * @author PlovDev
 * @version 1.8
 * @since 1.7
 */
public class MissingEntitlementException extends AccessDeniedException {
    /**
     * Constructs a new MissingEntitlementException with no detail message.
     */
    public MissingEntitlementException() {
    }

    /**
     * Constructs a new MissingEntitlementException with the specified detail message.
     *
     * @param message the detail message
     */
    public MissingEntitlementException(String message) {
        super(message);
    }

    /**
     * Constructs a new MissingEntitlementException with the specified detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public MissingEntitlementException(String message, Throwable cause) {
        super(message, cause);
    }

    /**
     * Constructs a new MissingEntitlementException with the specified cause.
     *
     * @param cause the underlying cause
     */
    public MissingEntitlementException(Throwable cause) {
        super(cause);
    }
}