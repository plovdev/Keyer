package org.plovdev.keyer.implementations.unix.internal.structs;

import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;

import static java.lang.foreign.FunctionDescriptor.ofVoid;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.GLIB;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.readString;
import static org.plovdev.keyer.utils.NativeUtils.createVarHandle;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

/**
 * A wrapper around the native GLib {@code GError} structure.
 * <p>
 * Provides access to the error domain, code, and message, and automatically
 * frees the underlying native memory when closed.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public final class GError implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(GError.class);
    private static final MethodHandle G_ERROR_FREE = findFunction(GLIB, "g_error_free", ofVoid(ADDRESS));

    private static final StructLayout G_ERROR_STRUCT = MemoryLayout.structLayout(
            ValueLayout.JAVA_INT.withName("domain"),
            ValueLayout.JAVA_INT.withName("code"),
            ADDRESS.withName("message")
    );
    private static final VarHandle DOMAIN_HANDLE = createVarHandle(G_ERROR_STRUCT, "domain");
    private static final VarHandle CODE_HANDLE = createVarHandle(G_ERROR_STRUCT, "code");
    private static final VarHandle MSG_HANDLE = createVarHandle(G_ERROR_STRUCT, "message");

    private final MemorySegment errorPtr;

    private final int domain;
    private final int code;
    private final String message;

    /**
     * Constructs a new GError wrapper from the given native pointer.
     *
     * @param errPtr the pointer to the native GError structure
     */
    public GError(@NonNull MemorySegment errPtr) {
        this.errorPtr = errPtr.reinterpret(16);
        this.domain = (int) DOMAIN_HANDLE.get(errorPtr, 0L);
        this.code = (int) CODE_HANDLE.get(errorPtr, 0L);
        this.message = readString((MemorySegment) MSG_HANDLE.get(errorPtr, 0L));
    }

    /**
     * Returns the pointer to the native GError structure.
     *
     * @return the native error pointer
     */
    public MemorySegment getErrorPtr() {
        return errorPtr;
    }

    /**
     * Returns the error domain.
     *
     * @return the error domain code
     */
    public int domain() {
        return domain;
    }

    /**
     * Returns the error code.
     *
     * @return the error code within the domain
     */
    public int code() {
        return code;
    }

    /**
     * Returns the human-readable error message.
     *
     * @return the error message
     */
    public String message() {
        return message;
    }

    /**
     * Frees the native GError structure.
     * <p>
     * Errors during cleanup are logged but not propagated.
     */
    @Override
    public void close() {
        try {
            G_ERROR_FREE.invokeExact(errorPtr);
        } catch (Throwable e) {
            log.error("Unable to cleanup GError: ", e);
        }
    }
}