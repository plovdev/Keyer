package org.plovdev.keyer.implementations.unix.internal;

import module java.base;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.plovdev.keyer.exceptions.AccessDeniedException;
import org.plovdev.keyer.exceptions.KeyerException;
import org.plovdev.keyer.implementations.unix.internal.structs.GError;
import org.plovdev.keyer.implementations.unix.internal.structs.GList;
import org.plovdev.keyer.implementations.unix.internal.structs.SecretValue;
import org.plovdev.keyer.utils.CharactersUtils;
import org.plovdev.keyer.utils.NativeUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import static java.lang.foreign.FunctionDescriptor.of;
import static java.lang.foreign.Linker.Option.firstVariadicArg;
import static java.lang.foreign.MemorySegment.NULL;
import static java.lang.foreign.ValueLayout.*;
import static org.plovdev.keyer.implementations.unix.internal.SchemaCacheManager.getSchemaFor;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.*;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

/**
 * Unix/Linux native implementation using libsecret.
 * <p>
 * Provides low-level access to Libsecret.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.5
 */
public final class UnixKeychainNative {
    private static final Logger log = LoggerFactory.getLogger(UnixKeychainNative.class);

    // Function descriptors for libsecret API
    private static final MethodHandle LOOKUP_SYNC = findFunction(SECRET, "secret_password_lookup_binary_sync", of(ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS), firstVariadicArg(3));
    private static final MethodHandle SEARCH_SYNC = findFunction(SECRET, "secret_password_search_sync", of(ADDRESS, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, ADDRESS), firstVariadicArg(4));
    private static final MethodHandle STORE_SYNC = findFunction(SECRET, "secret_password_store_binary_sync", of(JAVA_BOOLEAN, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS), firstVariadicArg(5));
    private static final MethodHandle CLEAR_SYNC = findFunction(SECRET, "secret_password_clear_sync", of(JAVA_BOOLEAN, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS, ADDRESS), firstVariadicArg(3));
    private static final MethodHandle CLEAR_ALL_SYNC = findFunction(SECRET, "secret_password_clear_sync", of(JAVA_BOOLEAN, ADDRESS, ADDRESS, ADDRESS, ADDRESS), firstVariadicArg(3));

    private static final int SECRET_SEARCH_ALL = 2;

    /**
     * Private constructor to prevent instantiation.
     */
    private UnixKeychainNative() {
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

        byte[] rawBytes = getRawPassword(app, alias);
        if (rawBytes == null) {
            return null;
        }
        try {
            return CharactersUtils.bytesToCharsUTF_16LE(rawBytes);
        } finally {
            Arrays.fill(rawBytes, (byte) 0);
        }
    }

    /**
     * Retrieves a password as a byte array directly from the Keychain.
     *
     * @param appId the service name
     * @param alias the account name
     * @return password as byte array, or {@code null} if not found
     * @throws KeyerException if a native call fails
     */
    public static byte @Nullable [] getRawPassword(String appId, String alias) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);

        try (var arena = Arena.ofConfined()) {
            MemorySegment secretSchema = getSchemaFor(appId);
            MemorySegment aliasSegment = arena.allocateFrom(alias);
            MemorySegment errorPtr = arena.allocate(ADDRESS);
            MemorySegment secureValuePtr;
            synchronized (UnixKeychainNative.class) {
                secureValuePtr = (MemorySegment) LOOKUP_SYNC.invokeExact(
                        secretSchema,
                        NULL,
                        errorPtr,
                        ALIAS_MEMORY_SEGMENT,
                        aliasSegment,
                        NULL
                );
            }

            MemorySegment errorSegment = errorPtr.get(ADDRESS, 0);
            if (errorSegment.address() != 0) {
                try (GError error = new GError(errorSegment)) {
                    if (error.code() == NO_SUCH_OBJECT) {
                        return null;
                    }
                    throwException(error);
                }
            }

            if (secureValuePtr.address() == 0) {
                return null;
            }
            try (SecretValue value = new SecretValue(secureValuePtr)) {
                log.debug("Password received successfully");
                return value.getValue();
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
     * to {@link #setPassword(String, String, byte[])}.
     * The char array is zeroed after conversion.
     *
     * @param app         the service name.
     * @param alias       the account name.
     * @param newPassword the password to store.
     * @throws KeyerException if the operation fails
     */
    public static void setPassword(String app, String alias, char[] newPassword) {
        Objects.requireNonNull(app);
        Objects.requireNonNull(alias);
        Objects.requireNonNull(newPassword);

        byte[] passBytes = CharactersUtils.charsUTF_16LEToBytes(newPassword);
        try {
            setPassword(app, alias, passBytes);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    /**
     * Stores or updates a password in the secret service.
     * <p>
     * If a password with the same service/account already exists,
     * it will be overwritten. The password is stored with a descriptive
     * label in the format {@code "service - account"}.
     *
     * @param appId       the service name.
     * @param alias       the account name.
     * @param newPassword the password as byte array.
     * @throws KeyerException        if the operation fails.
     * @throws AccessDeniedException if the secret service is locked.
     */
    public static void setPassword(String appId, String alias, byte[] newPassword) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);
        Objects.requireNonNull(newPassword);

        try (var arena = Arena.ofConfined();
             SecretValue secretValue = new SecretValue(newPassword)) {
            MemorySegment secretSchema = getSchemaFor(appId);
            MemorySegment label = formLabel(arena, appId, alias);
            MemorySegment aliasPtr = arena.allocateFrom(alias);
            MemorySegment errorPtr = arena.allocate(ADDRESS);

            boolean success;
            synchronized (UnixKeychainNative.class) {
                success = (boolean) STORE_SYNC.invokeExact(
                        secretSchema,
                        NULL,
                        label,
                        secretValue.getPointer(),
                        NULL,
                        errorPtr,
                        ALIAS_MEMORY_SEGMENT,
                        aliasPtr,
                        NULL
                );
            }

            MemorySegment errorSegment = errorPtr.get(ADDRESS, 0);
            if (errorSegment.address() != 0 || !success) {
                try (GError error = new GError(errorSegment)) {
                    throwException(error);
                }
            }
            log.debug("Password stored successfully");
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to store password", t);
        }
    }

    /**
     * Deletes a password from the secret service.
     * <p>
     * If the password does not exist, the operation succeeds silently.
     *
     * @param appId the service name
     * @param alias the account name
     * @throws KeyerException        if the operation fails.
     * @throws AccessDeniedException if the secret service is locked.
     */
    public static void deletePassword(String appId, String alias) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);

        try (var arena = Arena.ofConfined()) {
            deletePassword(errorPtr -> (boolean) CLEAR_SYNC.invokeExact(getSchemaFor(appId), NULL, errorPtr, ALIAS_MEMORY_SEGMENT, arena.allocateFrom(alias), NULL));
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to delete password", t);
        }
    }

    /**
     * Retrieves all alias names stored in the secret service for the given application.
     *
     * @param appId the service name
     * @return a set of all stored alias names, or an empty set if none exist
     * @throws KeyerException if a native call fails
     */
    public static @NonNull Set<String> getAllAliases(String appId) {
        Objects.requireNonNull(appId);
        Set<String> aliases = new HashSet<>();

        try (Arena arena = Arena.ofConfined()) {
            MemorySegment secretSchema = getSchemaFor(appId);
            MemorySegment errorPtr = arena.allocate(ADDRESS);

            MemorySegment glistPtr;
            synchronized (UnixKeychainNative.class) {
                glistPtr = (MemorySegment) SEARCH_SYNC.invokeExact(
                        secretSchema,
                        SECRET_SEARCH_ALL,
                        NULL,
                        errorPtr,
                        NULL
                );
            }
            MemorySegment errorSegment = errorPtr.get(ADDRESS, 0);
            if (!NativeUtils.isMemorySegmentEmpty(errorSegment)) {
                try (GError error = new GError(errorSegment)) {
                    throwException(error);
                }
            }

            try (GList<String> aliasesGlist = new GList<>(glistPtr, AliasObjectConverter.INSTANCE)) {
                for (String alias : aliasesGlist) {
                    if (alias != null && !alias.isBlank()) {
                        aliases.add(alias);
                    }
                }
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to select all aliases", t);
        }

        return aliases;
    }

    /**
     * Deletes all passwords associated with the given application from the secret service.
     * <p>
     * If no passwords exist, the operation succeeds silently.
     *
     * @param appId the service name
     * @throws KeyerException if the operation fails
     */
    public static void deleteAll(String appId) {
        Objects.requireNonNull(appId);

        try {
            deletePassword(errorPtr -> (boolean) CLEAR_ALL_SYNC.invokeExact(getSchemaFor(appId), NULL, errorPtr, NULL));
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to delete password", t);
        }
    }

    /**
     * Executes the given delete action and handles any resulting GLib error.
     *
     * @param invokeDelete the delete action to execute
     * @throws Throwable if a native call fails
     */
    private static void deletePassword(@NonNull DeleteAction invokeDelete) throws Throwable {
        try (var arena = Arena.ofConfined()) {
            MemorySegment errorPtr = arena.allocate(ADDRESS);
            boolean success;
            synchronized (UnixKeychainNative.class) {
                success = invokeDelete.invoke(errorPtr);
            }

            if (!success) {
                MemorySegment errorSegment = errorPtr.get(ADDRESS, 0);
                if (!NativeUtils.isMemorySegmentEmpty(errorSegment)) {
                    try (GError error = new GError(errorSegment)) {
                        throwException(error);
                    }
                }
            }
            log.debug("Password deleted successfully");
        }
    }

    /**
     * A functional interface representing a native delete operation.
     */
    @FunctionalInterface
    private interface DeleteAction {
        /**
         * Executes the native delete operation.
         *
         * @param errorPtr the pointer to receive the GLib error
         * @return {@code true} if the operation succeeded, {@code false} otherwise
         * @throws Throwable if a native call fails
         */
        boolean invoke(MemorySegment errorPtr) throws Throwable;
    }
}