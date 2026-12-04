package org.plovdev.keyer.implementations.unix.internal;

import org.jspecify.annotations.NonNull;
import org.plovdev.keyer.exceptions.KeyerException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.Arrays;
import java.util.Objects;

import static java.lang.foreign.ValueLayout.*;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.SECRET;
import static org.plovdev.keyer.utils.NativeUtils.LINKER;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

public final class SecretValue implements AutoCloseable {
    public static final String CONTENT_TYPE = "application/octet-stream"; // Always application/octet-stream

    private static final MethodHandle CREATE_SECRET_VALUE = findFunction(SECRET, LINKER, "secret_value_new", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
    private static final MethodHandle GET_SECRET_VALUE = findFunction(SECRET, LINKER, "secret_value_get", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
    private static final MethodHandle UNREF_SECRET_VALUE = findFunction(SECRET, LINKER, "secret_value_unref", FunctionDescriptor.ofVoid(ADDRESS));
    private static final Logger log = LoggerFactory.getLogger(SecretValue.class);

    private final MemorySegment pointer;

    private final byte[] value;
    private int length;

    public SecretValue(byte @NonNull [] value) {
        Objects.requireNonNull(value);
        this.value = value;
        this.length = value.length;

        try (var arena = Arena.ofConfined()) {
            MemorySegment valueSegment = arena.allocateFrom(JAVA_BYTE, value);
            try {
                pointer = (MemorySegment) CREATE_SECRET_VALUE.invokeExact(valueSegment, (long) length, arena.allocateFrom(CONTENT_TYPE));
            } finally {
                valueSegment.fill((byte) 0);
            }
        } catch (Throwable e) {
            throw new KeyerException("Unable to create a new SecretValue", e);
        }
    }

    public SecretValue(MemorySegment pointer) {
        Objects.requireNonNull(pointer);

        if (pointer.equals(MemorySegment.NULL) || pointer.address() == 0) {
            throw new NullPointerException("SecretValue pointer is empty");
        }

        try {
            this.pointer = pointer;

            this.value = readSecretValue(pointer);
            this.length = value.length;
        } catch (Throwable e) {
            throw new KeyerException("Unable to read SecretValue from ptr", e);
        }
    }

    private static byte[] readSecretValue(MemorySegment secretPointer) throws Throwable {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment lengthPtr = arena.allocate(ADDRESS);
            MemorySegment valuePtr = (MemorySegment) GET_SECRET_VALUE.invokeExact(secretPointer, lengthPtr);

            long totalSize = lengthPtr.get(JAVA_LONG, 0L);
            byte[] bytes;
            if (valuePtr.equals(MemorySegment.NULL) || totalSize <= 0) {
                bytes = new byte[0];
            } else {
                bytes = valuePtr.reinterpret(totalSize).toArray(JAVA_BYTE);
            }

            return bytes;
        }
    }

    public MemorySegment getPointer() {
        return pointer;
    }

    public byte[] getValue() {
        return value;
    }

    public int getLength() {
        return length;
    }

    public void ereasePassword() {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }

    @Override
    public void close() {
        length = 0;
        try {
            if (pointer != null && !pointer.equals(MemorySegment.NULL)) {
                UNREF_SECRET_VALUE.invokeExact(pointer);
            }
        } catch (Throwable e) {
            log.error("Unable to cleanup SecretValue: ", e);
        }
    }
}