package org.plovdev.keyer.exceptions;

/**
 * Thrown when verification of user credentials fails.
 * <p>
 * This typically occurs when biometric authentication does not match
 * the enrolled data, or when an incorrect system password is entered.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.8-beta
 */
public class VerificationFailedException extends KeyerException {
    /**
     * Constructs a new VerificationFailedException with the specified detail message.
     *
     * @param message the detail message
     */
    public VerificationFailedException(String message) {
        super(message);
    }

    /**
     * Constructs a new VerificationFailedException with the specified detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public VerificationFailedException(String message, Throwable cause) {
        super(message, cause);
    }
}