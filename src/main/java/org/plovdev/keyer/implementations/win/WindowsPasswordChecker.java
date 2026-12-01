package org.plovdev.keyer.implementations.win;

import org.plovdev.keyer.implementations.win.internal.WindowsPasswordCheckerImpl;
import org.plovdev.keyer.utils.KeychainUtils;
import org.plovdev.keyer.utils.Platform;

public final class WindowsPasswordChecker {
    private WindowsPasswordChecker() {
    }


    public static boolean isPasswordInstalled() {
        checkOS();
        return WindowsPasswordCheckerImpl.isPasswordInstalled();
    }

    public static boolean checkPassword(char[] passwordChars) {
        checkOS();
        return WindowsPasswordCheckerImpl.checkPassword(passwordChars);
    }

    private static void checkOS() {
        KeychainUtils.checkOSCompatibility(Platform.WINDOWS);
    }
}