package org.plovdev.keyer.implementations.unix.internal;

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
import static java.lang.foreign.SymbolLookup.libraryLookup;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.ARENA;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.readString;
import static org.plovdev.keyer.utils.NativeUtils.*;

public final class GError implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(GError.class);
    private static final MethodHandle G_ERROR_FREE = findFunction(libraryLookup("libglib-2.0.so.0", ARENA), LINKER, "g_error_free", ofVoid(ADDRESS));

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

    public GError(@NonNull MemorySegment errPtr) {
        this.errorPtr = errPtr.reinterpret(16);
        this.domain = (int) DOMAIN_HANDLE.get(errorPtr, 0L);
        this.code = (int) CODE_HANDLE.get(errorPtr, 0L);
        this.message = readString((MemorySegment) MSG_HANDLE.get(errorPtr, 0L));
    }

    public MemorySegment getErrorPtr() {
        return errorPtr;
    }

    public int domain() {
        return domain;
    }

    public int code() {
        return code;
    }

    public String message() {
        return message;
    }

    @Override
    public void close() {
        try {
            G_ERROR_FREE.invokeExact(errorPtr);
        } catch (Throwable e) {
            log.error("Unable to cleanup GError: ", e);
        }
    }
}