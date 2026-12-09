package org.plovdev.keyer.implementations.unix.internal;

import org.jspecify.annotations.NonNull;
import org.plovdev.keyer.exceptions.AccessDeniedException;
import org.plovdev.keyer.exceptions.KeyerException;
import org.plovdev.keyer.implementations.unix.internal.structs.GError;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.plovdev.keyer.utils.NativeUtils.LINKER;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

/**
 * Utility class for Unix native operations.
 * <p>
 * Provides libsecret library loading and schema name determination
 * based on the application's main class package.
 * <p>
 * This class cannot be instantiated.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.6
 */
public final class UnixNativeUtils {
    private static final Logger log = LoggerFactory.getLogger(UnixNativeUtils.class);
    private static final String[] POSSIBLE_LIBSECRET_PATHS = {"libsecret-1.so.0", "libsecret-1.so", "libsecret-1.so.0.0.0", "/usr/lib/libsecret-1.so", "/usr/lib/x86_64-linux-gnu/libsecret-1.so", "/usr/lib/x86_64-linux-gnu/libsecret-1.so.0", "/usr/lib/x86_64-linux-gnu/libsecret-1.so.0.0.0", "/usr/lib64/libsecret-1.so", "/usr/lib/aarch64-linux-gnu/libsecret-1.so"};

    public static final Arena ARENA = Arena.ofShared();
    public static final SymbolLookup SECRET = loadLibrary();
    public static final SymbolLookup DEFAULT = LINKER.defaultLookup();
    public static final SymbolLookup GLIB = SymbolLookup.libraryLookup("libglib-2.0.so.0", ARENA);
    public static final SymbolLookup GOBJECT = SymbolLookup.libraryLookup("libgobject-2.0.so.0", ARENA);

    static final MemorySegment ALIAS_MEMORY_SEGMENT = ARENA.allocateFrom("alias");
    static final MethodHandle STRLEN = findFunction(DEFAULT, "strlen", FunctionDescriptor.of(ValueLayout.JAVA_LONG, ADDRESS));

    private static final MethodHandle SECRET_ERROR_GET_QUARK = findFunction(SECRET, "secret_error_get_quark", FunctionDescriptor.of(ValueLayout.JAVA_INT));
    public static final int SECRET_ERROR_DOMAIN = getQuark();

    /**
     * Retrieves the GLib quark for secret service errors.
     *
     * @return the error domain quark
     * @throws ExceptionInInitializerError if the native call fails
     */
    private static int getQuark() {
        try {
            return (int) SECRET_ERROR_GET_QUARK.invokeExact();
        } catch (Throwable e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    //====ERROR CODES====\\
    static final int SECRET_IS_LOCKED = 2;
    static final int NO_SUCH_OBJECT = 3;
    static final int WRONG_TYPE = 8;

    /**
     * Private constructor to prevent instantiation.
     */
    private UnixNativeUtils() {
        throw new UnsupportedOperationException();
    }

    /**
     * Loads libsecret shared library from system paths.
     * <p>
     * Searches through common library paths including:
     * <ul>
     *     <li>Standard library names (libsecret-1.so, libsecret-1.so.0, etc.)</li>
     *     <li>Distribution-specific paths (/usr/lib/, /usr/lib64/, /usr/lib/x86_64-linux-gnu/, etc.)</li>
     * </ul>
     *
     * @return SymbolLookup for libsecret
     * @throws UnsatisfiedLinkError if libsecret cannot be loaded from any known path
     */
    static @NonNull SymbolLookup loadLibrary() {
        SymbolLookup lookup = null;
        for (String path : POSSIBLE_LIBSECRET_PATHS) {
            try {
                lookup = SymbolLookup.libraryLookup(path, UnixNativeUtils.ARENA);
                break;
            } catch (Exception e) {
                log.debug("Failed to load libsecret from {}: {}", path, e.getMessage());
            }
        }
        if (lookup == null) {
            throw new UnsatisfiedLinkError("Unable to load libsecret");
        }

        return lookup;
    }

    /**
     * Reads a null-terminated UTF-8 string from native memory.
     *
     * @param msgPtr the pointer to the native string
     * @return the decoded Java string
     * @throws KeyerException if the string cannot be read
     */
    public static String readString(MemorySegment msgPtr) {
        try {
            long len = (long) STRLEN.invokeExact(msgPtr);
            return msgPtr.reinterpret(len + 1).getString(0);
        } catch (Throwable e) {
            throw new KeyerException("LINUX: Unable to read string", e);
        }
    }

    /**
     * Formats label for secret item.
     *
     * @param arena the arena used to allocate the label
     * @param app   service name
     * @param alias account name
     * @return formatted label
     */
    static @NonNull MemorySegment formLabel(@NonNull Arena arena, String app, String alias) {
        return arena.allocateFrom(String.format("%s - %s", app, alias));
    }

    /**
     * Throws the appropriate exception for the given GLib error.
     * <p>
     * If the error is {@code NO_SUCH_OBJECT}, the method returns silently.
     *
     * @param error the native GLib error structure
     * @throws AccessDeniedException    if the secret service is locked
     * @throws IllegalArgumentException if the secret type is wrong
     * @throws KeyerException           for all other errors
     */
    static void throwException(@NonNull GError error) {
        String msg = error.message();
        int code = error.code();
        int domain = error.domain();

        if (domain == SECRET_ERROR_DOMAIN) {
            switch (code) {
                case NO_SUCH_OBJECT -> {
                    return;
                }
                case SECRET_IS_LOCKED -> throw new AccessDeniedException(msg);
                case WRONG_TYPE -> throw new IllegalArgumentException(msg);
                default ->
                        throw new KeyerException(String.format("Secret service error (Message: %s, Code: %d)", msg, code));
            }
        }

        throw new KeyerException(String.format("Failed to access keyring (Domain: %d, Message: %s, Code: %d)", domain, msg, code));
    }
}