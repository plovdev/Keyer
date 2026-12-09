package org.plovdev.keyer.implementations.unix.internal.structs;

import org.jspecify.annotations.NonNull;
import org.plovdev.keyer.exceptions.KeyerException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.Objects;

import static java.lang.foreign.ValueLayout.*;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.SECRET;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

/**
 * A wrapper around the native libsecret {@code SecretValue} structure.
 * <p>
 * Provides access to the raw secret bytes and automatically unrefs the
 * underlying native object when closed.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public final class SecretValue implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(SecretValue.class);
    public static final String CONTENT_TYPE = "application/octet-stream"; // Always application/octet-stream

    private static final MethodHandle CREATE_SECRET_VALUE = findFunction(SECRET, "secret_value_new", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
    private static final MethodHandle GET_SECRET_VALUE = findFunction(SECRET, "secret_value_get", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
    private static final MethodHandle UNREF_SECRET_VALUE = findFunction(SECRET, "secret_value_unref", FunctionDescriptor.ofVoid(ADDRESS));

    private final MemorySegment pointer;

    private final byte[] value;
    private int length;

    /**
     * Constructs a new SecretValue from the given byte array.
     *
     * @param value the secret bytes to wrap
     * @throws KeyerException if the native SecretValue cannot be created
     */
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

    /**
     * Constructs a new SecretValue wrapper from the given native pointer.
     *
     * @param pointer the pointer to the native SecretValue structure
     * @throws NullPointerException if the pointer is empty
     * @throws KeyerException       if the native SecretValue cannot be read
     */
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

    /**
     * Reads the secret bytes from the given native SecretValue pointer.
     *
     * @param secretPointer the pointer to the native SecretValue structure
     * @return the secret bytes, or an empty array if the value is empty or NULL
     * @throws Throwable if a native call fails
     */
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

    /**
     * Returns the pointer to the native SecretValue structure.
     *
     * @return the native SecretValue pointer
     */
    public MemorySegment getPointer() {
        return pointer;
    }

    /**
     * Returns the secret bytes.
     *
     * @return the secret bytes
     */
    public byte[] getValue() {
        return value;
    }

    /**
     * Returns the length of the secret in bytes.
     *
     * @return the secret length
     */
    public int getLength() {
        return length;
    }

    /**
     * Unrefs the native SecretValue structure.
     * <p>
     * Errors during cleanup are logged but not propagated.
     */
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