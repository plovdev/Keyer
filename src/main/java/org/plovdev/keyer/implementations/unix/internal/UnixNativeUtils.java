package org.plovdev.keyer.implementations.unix.internal;

import org.jspecify.annotations.NonNull;
import org.plovdev.keyer.exceptions.AccessDeniedException;
import org.plovdev.keyer.exceptions.KeyerException;
import org.plovdev.keyer.utils.NativeUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.*;
import java.lang.invoke.VarHandle;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.MemoryLayout.PathElement.sequenceElement;
import static java.lang.foreign.MemoryLayout.paddingLayout;
import static java.lang.foreign.MemoryLayout.sequenceLayout;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;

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
    private static final String[] POSSIBLE_LIBSECRET_PATHS = {"libsecret-1.so", "libsecret-1.so.0", "libsecret-1.so.0.0.0", "/usr/lib/libsecret-1.so", "/usr/lib/x86_64-linux-gnu/libsecret-1.so", "/usr/lib/x86_64-linux-gnu/libsecret-1.so.0", "/usr/lib/x86_64-linux-gnu/libsecret-1.so.0.0.0", "/usr/lib64/libsecret-1.so", "/usr/lib/aarch64-linux-gnu/libsecret-1.so"};

    static final Arena ARENA = Arena.ofShared();
    static final SymbolLookup SECRET = UnixNativeUtils.loadLibrary();

    private static final StructLayout SECRET_SCHEMA_ATTR = MemoryLayout.structLayout(
            ADDRESS.withName("name"),
            JAVA_INT.withName("type"),
            paddingLayout(4)
    );
    private static final SequenceLayout SECRET_SCHEMA_ATTRS = sequenceLayout(32, SECRET_SCHEMA_ATTR);
    private static final StructLayout SECRET_SCHEMA = MemoryLayout.structLayout(
            ADDRESS.withName("name"),
            JAVA_INT.withName("flags"),
            paddingLayout(4),
            SECRET_SCHEMA_ATTRS.withName("attributes"),
            paddingLayout(64)
    );
    private static final VarHandle SCHEMA_NAME_HANDLE = NativeUtils.createVarHandle(SECRET_SCHEMA, "name");
    private static final VarHandle SCHEMA_FLAGS_HANDLE = NativeUtils.createVarHandle(SECRET_SCHEMA, "flags");

    private static final VarHandle SCHEMA_ATTR0_NAME_HANDLE = SECRET_SCHEMA.varHandle(groupElement("attributes"), sequenceElement(0), groupElement("name"));
    private static final VarHandle SCHEMA_ATTR0_TYPE_HANDLE = SECRET_SCHEMA.varHandle(groupElement("attributes"), sequenceElement(0), groupElement("type"));

    private static final int SCHEMA_ATTRIBUTE_STRING = 0;

    //====ERROR CODES====\\
    // private static final int SECRET_ERROR_PROTOCOL = 1;
    static final int SECRET_IS_LOCKED = 2;
    static final int NO_SUCH_OBJECT = 3;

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
                log.debug("Failed to load libsecret from {}:", path, e);
            }
        }
        if (lookup == null) {
            throw new UnsatisfiedLinkError("Unable to load libsecret");
        }

        return lookup;
    }

    static @NonNull GError readGError(@NonNull MemorySegment errorPtr) {
        String message = "Unknown GLib error";
        MemorySegment messagePtr = errorPtr.get(ValueLayout.ADDRESS, 8);
        if (messagePtr.address() != 0) {
            message = messagePtr.getString(0);
        }
        return new GError(message, errorPtr.get(ValueLayout.JAVA_INT, 4));
    }

    static MemorySegment createSchema(@NonNull Arena arena, String appId) {
        MemorySegment schemaSegment = arena.allocate(SECRET_SCHEMA);
        SCHEMA_NAME_HANDLE.set(schemaSegment, 0L, arena.allocateFrom(appId));
        SCHEMA_FLAGS_HANDLE.set(schemaSegment, 0L, 0);
        SCHEMA_ATTR0_NAME_HANDLE.set(schemaSegment, 0L, arena.allocateFrom("alias"));
        SCHEMA_ATTR0_TYPE_HANDLE.set(schemaSegment, 0L, SCHEMA_ATTRIBUTE_STRING);

        return schemaSegment;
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

    static void throwException(@NonNull GError error) {
        switch (error.code()) {
            case NO_SUCH_OBJECT:
                break;
            case SECRET_IS_LOCKED:
                throw new AccessDeniedException(error.msg());
            default:
                throw new KeyerException(String.format("Failed to get password (Message: %s, Code: %d)", error.msg(), error.code()));
        }
    }
}