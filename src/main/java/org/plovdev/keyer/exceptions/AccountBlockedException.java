package org.plovdev.keyer.exceptions;

/**
 * Thrown when the user account is blocked or disabled in the system.
 * <p>
 * This typically occurs when the operating system refuses authentication
 * because the account has been locked out due to security policies.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public class AccountBlockedException extends AccessDeniedException {
    /**
     * Constructs a new AccountBlockedException with the specified detail message.
     *
     * @param message the detail message
     */
    public AccountBlockedException(String message) {
        super(message);
    }

    /**
     * Constructs a new AccountBlockedException with the specified detail message and cause.
     *
     * @param message the detail message
     * @param cause   the underlying cause
     */
    public AccountBlockedException(String message, Throwable cause) {
        super(message, cause);
    }
}