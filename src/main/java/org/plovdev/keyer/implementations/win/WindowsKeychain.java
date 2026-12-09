package org.plovdev.keyer.implementations.win;

import org.plovdev.keyer.AuthorizationMethod;
import org.plovdev.keyer.Keychain;
import org.plovdev.keyer.implementations.win.internal.WindowsKeychainNative;
import org.plovdev.keyer.utils.KeychainUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;

/**
 * Windows implementation of the {@link Keychain} interface.
 * <p>
 * Provides access to Windows Credential Manager via native calls to Advapi32.dll.
 * Stores generic credentials using the Windows Vault.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.0
 */
public class WindowsKeychain implements Keychain {
    /**
     * Supported authentication methods on Windows implementation
     */
    private static final Set<AuthorizationMethod> SUPPORTED_METHODS = Set.of(AuthorizationMethod.NONE, AuthorizationMethod.PASSWORD);
    private static final Logger log = LoggerFactory.getLogger(WindowsKeychain.class);
    private final String appId;

    /**
     * Constructs a WindowsKeychain instance.
     *
     * @param appId application identifier used as credential target prefix
     */
    public WindowsKeychain(String appId) {
        this.appId = appId;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public char[] getPassword(String alias) {
        return WindowsKeychainNative.getPassword(appId, alias);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] getRawPassword(String alias) {
        return WindowsKeychainNative.getRawPassword(appId, alias);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void setPassword(String alias, char[] newPassword, AuthorizationMethod method) {
        KeychainUtils.checkAuthorizationMethod(supportedAuthMethods(), method);
        WindowsKeychainNative.setPassword(appId, alias, newPassword, method);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void setPassword(String alias, byte[] newPassword, AuthorizationMethod method) {
        KeychainUtils.checkAuthorizationMethod(supportedAuthMethods(), method);
        WindowsKeychainNative.setPassword(appId, alias, newPassword, method);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void deletePassword(String alias) {
        WindowsKeychainNative.deletePassword(appId, alias);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Set<AuthorizationMethod> supportedAuthMethods() {
        return SUPPORTED_METHODS;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public Set<String> aliases() {
        return WindowsKeychainNative.getAllAliases(appId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void deleteService() {
        WindowsKeychainNative.deleteAll(appId);
    }
}