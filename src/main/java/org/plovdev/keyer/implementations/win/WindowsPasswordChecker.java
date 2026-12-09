package org.plovdev.keyer.implementations.win;

import org.plovdev.keyer.Platform;
import org.plovdev.keyer.implementations.win.internal.WindowsPasswordCheckerImpl;
import org.plovdev.keyer.utils.KeychainUtils;

/**
 * Public facade for verifying Windows user credentials.
 * <p>
 * Delegates the verification to the internal implementation after
 * ensuring the current operating system is Windows.
 * <p>
 * This class cannot be instantiated.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public final class WindowsPasswordChecker {
    /**
     * Private constructor to prevent instantiation.
     */
    private WindowsPasswordChecker() {
        throw new UnsupportedOperationException();
    }

    /**
     * Checks whether a password is configured for the current user.
     *
     * @return {@code true} if a password is configured, {@code false} otherwise
     * @throws org.plovdev.keyer.exceptions.KeyerException if the check fails or the current OS is not supported
     */
    public static boolean isPasswordInstalled() {
        checkOS();
        return WindowsPasswordCheckerImpl.isPasswordInstalled();
    }

    /**
     * Verifies the given password against the current Windows user account.
     * <p>
     * The provided array is cleared after the verification completes,
     * regardless of the result.
     *
     * @param passwordChars the password characters to verify
     * @return {@code true} if the password is correct, {@code false} otherwise
     * @throws org.plovdev.keyer.exceptions.KeyerException if verification fails or the current OS is not supported
     */
    public static boolean checkPassword(char[] passwordChars) {
        checkOS();
        return WindowsPasswordCheckerImpl.checkPassword(passwordChars);
    }

    /**
     * Verifies that the current operating system is Windows.
     *
     * @throws org.plovdev.keyer.exceptions.PlatformNotSupportedException if the current OS is not Windows
     */
    private static void checkOS() {
        KeychainUtils.checkOSCompatibility(Platform.WINDOWS);
    }
}