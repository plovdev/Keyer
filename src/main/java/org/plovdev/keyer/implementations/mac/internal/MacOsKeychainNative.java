package org.plovdev.keyer.implementations.mac.internal;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.plovdev.keyer.AuthorizationMethod;
import org.plovdev.keyer.exceptions.KeyerException;
import org.plovdev.keyer.utils.CharactersUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.util.*;

import static java.lang.foreign.ValueLayout.*;
import static org.plovdev.keyer.implementations.mac.internal.MacOsNativeUtils.*;
import static org.plovdev.keyer.utils.NativeUtils.*;

/**
 * Low-level native bridge for macOS Keychain access.
 * <p>
 * This class interacts directly with {@code Security.framework} to perform
 * CRUD operations on Generic Password items.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.0
 */
public final class MacOsKeychainNative {
    private static final Logger log = LoggerFactory.getLogger(MacOsKeychainNative.class);

    private static final String ADD_PASSWORD_METHOD_NAME = "SecItemAdd";
    private static final String GET_PASSWORD_METHOD_NAME = "SecItemCopyMatching";
    private static final String UPDATE_PASSWORD_METHOD_NAME = "SecItemUpdate";
    private static final String DELETE_PASSWORD_METHOD_NAME = "SecItemDelete";

    private static final MethodHandle ADD_PASSWORD = findFunction(SECURITY, ADD_PASSWORD_METHOD_NAME, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private static final MethodHandle UPDATE_PASSWORD = findFunction(SECURITY, UPDATE_PASSWORD_METHOD_NAME, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private static final MethodHandle GET_PASSWORD = findFunction(SECURITY, GET_PASSWORD_METHOD_NAME, FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
    private static final MethodHandle DELETE_PASSWORD = findFunction(SECURITY, DELETE_PASSWORD_METHOD_NAME, FunctionDescriptor.of(JAVA_INT, ADDRESS));

    private static final MethodHandle CF_DATA_CREATE = findFunction(CORE_FOUNDATION, "CFDataCreate", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
    private static final MethodHandle CF_DATA_GET_LENGTH = findFunction(CORE_FOUNDATION, "CFDataGetLength", FunctionDescriptor.of(JAVA_LONG, ADDRESS));
    private static final MethodHandle CF_DATA_GET_BYTE_PTR = findFunction(CORE_FOUNDATION, "CFDataGetBytePtr", FunctionDescriptor.of(ADDRESS, ADDRESS));

    private static final MethodHandle CF_ARRAY_GET_COUNT = findFunction(CORE_FOUNDATION, "CFArrayGetCount", FunctionDescriptor.of(JAVA_LONG, ADDRESS));
    private static final MethodHandle CF_ARRAY_GET_AT_INDEX = findFunction(CORE_FOUNDATION, "CFArrayGetValueAtIndex", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG));
    private static final MethodHandle CF_DICT_GET_VALUE = findFunction(CORE_FOUNDATION, "CFDictionaryGetValue", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));

    private static final MemorySegment CLASS = findConstant(SECURITY, "kSecClass");
    private static final MemorySegment CLASS_GENERIC_PASSWORD = findConstant(SECURITY, "kSecClassGenericPassword");
    private static final MemorySegment ATTR_SERVICE = findConstant(SECURITY, "kSecAttrService");

    private static final MemorySegment RETURN_ATTRS = findConstant(SECURITY, "kSecReturnAttributes");
    private static final MemorySegment SEC_MATCH_LIMIT = findConstant(SECURITY, "kSecMatchLimit");
    private static final MemorySegment MATCH_LIMIT_ALL = findConstant(SECURITY, "kSecMatchLimitAll");

    private static final MemorySegment ATTR_ACCOUNT = findConstant(SECURITY, "kSecAttrAccount");
    private static final MemorySegment VALUE_DATA = findConstant(SECURITY, "kSecValueData");
    private static final MemorySegment RETURN_DATA = findConstant(SECURITY, "kSecReturnData");
    private static final MemorySegment BOOLEAN_TRUE = findConstant(SECURITY, "kCFBooleanTrue");

    private static final MethodHandle ACCESS_CONTROL_CREATE = findFunction(SECURITY, "SecAccessControlCreateWithFlags", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
    private static final MemorySegment ACCESSIBLE = findConstant(SECURITY, "kSecAttrAccessible");
    private static final MemorySegment ACCESSIBLE_WHEN_UNLOCKED = findConstant(SECURITY, "kSecAttrAccessibleWhenUnlockedThisDeviceOnly");
    private static final long ACCESS_CONTROL_BIOMETRY_CURRENT_SET = 1L << 3;
    private static final long ACCESS_CONTROL_DEVICE_PASSCODE = 1L << 4;

    private static final MemorySegment ACCESS_CONTROL = findConstant(SECURITY, "kSecAttrAccessControl");

    /**
     * Private constructor to prevent instantiation.
     */
    private MacOsKeychainNative() {
        throw new UnsupportedOperationException();
    }

    /**
     * Retrieves a password as a char array.
     * <p>
     * Converts the raw byte data from the Keychain to a char array using UTF-16LE
     * decoding. The raw byte array is zeroed immediately after conversion.
     *
     * @param app   the service name (application identifier)
     * @param alias the account name
     * @return password as char array, or {@code null} if not found
     * @throws KeyerException if a native call fails
     */
    public static char @Nullable [] getPassword(String app, String alias) {
        Objects.requireNonNull(app);
        Objects.requireNonNull(alias);

        byte[] bytes = getRawPassword(app, alias);
        if (bytes == null) {
            return null;
        }

        try {
            return CharactersUtils.bytesToCharsUTF_16LE(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * Retrieves a password as a byte array directly from the Keychain.
     *
     * @param app   the service name
     * @param alias the account name
     * @return password as byte array, or {@code null} if not found
     * @throws KeyerException if a native call fails unexpectedly
     */
    public static byte @Nullable [] getRawPassword(String app, String alias) {
        Objects.requireNonNull(app);
        Objects.requireNonNull(alias);

        try (var arena = Arena.ofConfined()) {
            MemorySegment appStr = createCFString(arena, app);
            MemorySegment aliasStr = createCFString(arena, alias);
            MemorySegment[] keys = {CLASS, ATTR_SERVICE, ATTR_ACCOUNT, RETURN_DATA};
            MemorySegment[] vals = {CLASS_GENERIC_PASSWORD, appStr, aliasStr, BOOLEAN_TRUE};

            MemorySegment queryDict = createDict(arena, keys, vals);
            try {
                MemorySegment resultPtr = arena.allocate(ADDRESS);

                int status;
                synchronized (MacOsKeychainNative.class) {
                    status = (int) GET_PASSWORD.invokeExact(queryDict, resultPtr);
                }
                log.debug("Password getting status: {}", status);
                if (status == NOT_FOUND) return null;
                throwException(status);

                MemorySegment cfData = resultPtr.get(ADDRESS, 0);
                try {
                    long length = (long) CF_DATA_GET_LENGTH.invokeExact(cfData);
                    MemorySegment bytePtr = (MemorySegment) CF_DATA_GET_BYTE_PTR.invokeExact(cfData);
                    return bytePtr.reinterpret(length).toArray(ValueLayout.JAVA_BYTE);
                } finally {
                    executeClear(cfData);
                }
            } finally {
                executeClear(appStr, aliasStr, queryDict);
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to receive password", t);
        }
    }

    /**
     * Stores a password from a char array.
     * <p>
     * Converts the char array to bytes using UTF-16LE encoding and delegates
     * to {@link #setPassword(String, String, AuthorizationMethod, byte[])}.
     *
     * @param appId       the service name.
     * @param alias       the account name.
     * @param method      the authorization method to use.
     * @param newPassword the password to store.
     * @throws KeyerException if the operation fails
     */
    public static void setPassword(String appId, String alias, AuthorizationMethod method, char[] newPassword) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);
        Objects.requireNonNull(method);
        Objects.requireNonNull(newPassword);

        byte[] passBytes = CharactersUtils.charsUTF_16LEToBytes(newPassword);
        try {
            setPassword(appId, alias, method, passBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    /**
     * Stores or updates a password in the Keychain.
     * <p>
     * If an existing entry is found, it is updated. Otherwise, a new entry is created.
     * When using biometric authorization, the keychain item is secured with
     * {@code kSecAttrAccessControl} requiring biometric authentication.
     *
     * @param app         the service name.
     * @param alias       the account name.
     * @param method      the authorization method, see {@link AuthorizationMethod}.
     * @param newPassword the password as byte array.
     * @throws KeyerException if the operation fails.
     */
    public static void setPassword(String app, String alias, AuthorizationMethod method, byte[] newPassword) {
        Objects.requireNonNull(app);
        Objects.requireNonNull(alias);
        Objects.requireNonNull(method);
        Objects.requireNonNull(newPassword);

        try (var arena = Arena.ofConfined()) {
            MemorySegment appStr = createCFString(arena, app);
            MemorySegment aliasStr = createCFString(arena, alias);
            MemorySegment passBlob = (newPassword.length > 0) ? arena.allocateFrom(ValueLayout.JAVA_BYTE, newPassword) : MemorySegment.NULL;
            MemorySegment passData = (MemorySegment) CF_DATA_CREATE.invokeExact(MemorySegment.NULL, passBlob, (long) newPassword.length);

            try {
                MemorySegment[] queryKeys = {CLASS, ATTR_SERVICE, ATTR_ACCOUNT};
                MemorySegment[] queryVals = {CLASS_GENERIC_PASSWORD, appStr, aliasStr};
                MemorySegment queryDict = createDict(arena, queryKeys, queryVals);

                List<MemorySegment> upKeys = new ArrayList<>();
                List<MemorySegment> upVals = new ArrayList<>();
                upKeys.add(VALUE_DATA);
                upVals.add(passData);

                switch (method) {
                    case BIOMETRY -> {
                        upKeys.add(ACCESS_CONTROL);
                        upVals.add(MacOsNativeUtils.createAccessControl(arena, ACCESS_CONTROL_CREATE, ACCESSIBLE_WHEN_UNLOCKED, ACCESS_CONTROL_BIOMETRY_CURRENT_SET));
                    }
                    case PASSWORD -> {
                        upKeys.add(ACCESS_CONTROL);
                        upVals.add(MacOsNativeUtils.createAccessControl(arena, ACCESS_CONTROL_CREATE, ACCESSIBLE_WHEN_UNLOCKED, ACCESS_CONTROL_DEVICE_PASSCODE));
                    }
                    case NONE -> {
                        upKeys.add(ACCESSIBLE);
                        upVals.add(ACCESSIBLE_WHEN_UNLOCKED);
                    }
                }
                MemorySegment updateDict = createDict(arena, upKeys.toArray(MemorySegment[]::new), upVals.toArray(MemorySegment[]::new));

                try {
                    int status;
                    synchronized (MacOsKeychainNative.class) {
                        status = (int) UPDATE_PASSWORD.invokeExact(queryDict, updateDict);

                        if (status == NOT_FOUND) {
                            upKeys.add(CLASS);
                            upVals.add(CLASS_GENERIC_PASSWORD);
                            upKeys.add(ATTR_SERVICE);
                            upVals.add(appStr);
                            upKeys.add(ATTR_ACCOUNT);
                            upVals.add(aliasStr);
                            MemorySegment addDict = createDict(arena, upKeys.toArray(MemorySegment[]::new), upVals.toArray(MemorySegment[]::new));
                            status = (int) ADD_PASSWORD.invokeExact(addDict, MemorySegment.NULL);
                            executeClear(addDict);
                        }
                    }
                    throwException(status);
                } finally {
                    executeClear(queryDict, updateDict);
                }
            } finally {
                if (passBlob != MemorySegment.NULL) {
                    passBlob.fill((byte) 0);
                }
                executeClear(appStr, aliasStr, passData);
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to store password", t);
        }
    }

    /**
     * Deletes a password entry from the Keychain.
     * <p>
     * If the entry does not exist, the operation succeeds silently.
     *
     * @param appId the service name
     * @param alias the account name
     * @throws KeyerException if the item exists but cannot be deleted
     */
    public static void deletePassword(String appId, String alias) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment appIdStr = createCFString(arena, appId);
            MemorySegment aliasStr = createCFString(arena, alias);

            int status = deletePassword(arena, appIdStr, aliasStr);
            throwException(status);
            log.debug("Password for {} deleted successfully", alias);
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to delete password", t);
        }
    }

    /**
     * Retrieves all alias names stored in the Keychain for the given application.
     *
     * @param appId the application identifier (service name)
     * @return a set of all stored alias names, or an empty set if none exist
     * @throws KeyerException if a native call fails
     */
    public static @NonNull Set<String> getAllAliases(String appId) {
        Objects.requireNonNull(appId);
        Set<String> aliases = new HashSet<>();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment appStr = createCFString(arena, appId);
            MemorySegment[] keys = {CLASS, ATTR_SERVICE, SEC_MATCH_LIMIT, RETURN_ATTRS};
            MemorySegment[] vals = {CLASS_GENERIC_PASSWORD, appStr, MATCH_LIMIT_ALL, BOOLEAN_TRUE};
            MemorySegment queryDict = createDict(arena, keys, vals);

            try {
                MemorySegment resultPtr = arena.allocate(ADDRESS);
                int status;
                synchronized (MacOsKeychainNative.class) {
                    status = (int) GET_PASSWORD.invokeExact(queryDict, resultPtr);
                }
                throwException(status);

                MemorySegment cfArray = resultPtr.get(ADDRESS, 0);
                try {
                    if (isMemorySegmentEmpty(cfArray)) {
                        log.debug("Aliases in {} is empty", appId);
                        return aliases;
                    }

                    long cfItemsCount = (long) CF_ARRAY_GET_COUNT.invokeExact(cfArray);
                    for (long l = 0; l < cfItemsCount; l++) {
                        MemorySegment cfDict = (MemorySegment) CF_ARRAY_GET_AT_INDEX.invokeExact(cfArray, l);
                        MemorySegment cfAlias = (MemorySegment) CF_DICT_GET_VALUE.invokeExact(cfDict, ATTR_ACCOUNT);
                        String alias = readCFString(arena, cfAlias);
                        if (alias != null) {
                            aliases.add(alias);
                        }
                    }
                } finally {
                    executeClear(cfArray);
                }
            } finally {
                executeClear(appStr, queryDict);
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to select all aliases", t);
        }

        if (!aliases.isEmpty()) {
            log.debug("Collected {} aliases from {}", aliases.size(), appId);
        }
        return aliases;
    }

    /**
     * Deletes all passwords associated with the given application from the Keychain.
     * <p>
     * If no entries exist, the operation succeeds silently.
     *
     * @param appId the application identifier (service name)
     * @throws KeyerException if a native call fails
     */
    public static void deleteAll(String appId) {
        Objects.requireNonNull(appId);

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment appIdStr = createCFString(arena, appId);
            int status = deletePassword(arena, appIdStr, null);

            throwException(status);
            log.debug("All passwords in {} were deleted", appId);
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to select all aliases", t);
        }
    }

    /**
     * Deletes a specific password entry or all entries for the application.
     *
     * @param arena the arena used to allocate native memory
     * @param appId the application identifier (service name)
     * @param alias the account name, or {@code null} to delete all entries
     * @return the native operation status code
     * @throws Throwable if a native call fails
     */
    private static int deletePassword(Arena arena, MemorySegment appId, MemorySegment alias) throws Throwable {
        MemorySegment[] keys = {CLASS, ATTR_SERVICE, ATTR_ACCOUNT};
        MemorySegment[] vals = {CLASS_GENERIC_PASSWORD, appId, alias};

        if (alias == null) {
            keys[2] = SEC_MATCH_LIMIT;
            vals[2] = MATCH_LIMIT_ALL;
        }

        MemorySegment queryDict = createDict(arena, keys, vals);
        try {
            synchronized (MacOsKeychainNative.class) {
                return (int) DELETE_PASSWORD.invokeExact(queryDict);
            }
        } finally {
            executeClear(alias, appId, queryDict);
        }
    }
}