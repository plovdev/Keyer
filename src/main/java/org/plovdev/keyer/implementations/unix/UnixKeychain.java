package org.plovdev.keyer.implementations.unix;

import org.plovdev.keyer.AuthorizationMethod;
import org.plovdev.keyer.Keychain;
import org.plovdev.keyer.implementations.unix.internal.UnixKeychainNative;
import org.plovdev.keyer.utils.KeychainUtils;

import java.util.Set;

/**
 * Unix implementation of the {@link Keychain} interface.
 * <p>
 * Provides access to the system keychain via libsecret.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.5
 */
public class UnixKeychain implements Keychain {
    /**
     * Supported authentication methods on unix implementation
     */
    private static final Set<AuthorizationMethod> SUPPORTED_METHODS = Set.of(AuthorizationMethod.NONE);
    private final String appId;

    /**
     * Constructs a UnixKeychain instance.
     *
     * @param appId application identifier used as attribute in secret service
     */
    public UnixKeychain(String appId) {
        this.appId = appId;
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public char[] getPassword(String alias) {
        return UnixKeychainNative.getPassword(appId, alias);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public byte[] getRawPassword(String alias) {
        return UnixKeychainNative.getRawPassword(appId, alias);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void setPassword(String alias, char[] newPassword, AuthorizationMethod method) {
        KeychainUtils.checkAuthorizationMethod(supportedAuthMethods(), method);
        UnixKeychainNative.setPassword(appId, alias, newPassword);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void setPassword(String alias, byte[] newPassword, AuthorizationMethod method) {
        KeychainUtils.checkAuthorizationMethod(supportedAuthMethods(), method);
        UnixKeychainNative.setPassword(appId, alias, newPassword);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void deletePassword(String alias) {
        UnixKeychainNative.deletePassword(appId, alias);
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
        return UnixKeychainNative.getAllAliases(appId);
    }

    /**
     * {@inheritDoc}
     */
    @Override
    public void deleteService() {
        UnixKeychainNative.deleteAll(appId);
    }
}