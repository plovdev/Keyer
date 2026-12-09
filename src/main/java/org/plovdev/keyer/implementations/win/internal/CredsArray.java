package org.plovdev.keyer.implementations.win.internal;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.MemorySegment;

/**
 * A wrapper around a native array of credentials.
 * <p>
 * Automatically clears the underlying native memory when closed.
 * Used as an {@link AutoCloseable} resource to ensure native memory is freed.
 *
 * @param arrPtr the pointer to the native credentials array
 * @param count  the number of credentials in the array
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public record CredsArray(MemorySegment arrPtr, int count) implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(CredsArray.class);

    /**
     * Clears the native memory associated with the credentials array.
     * <p>
     * Errors during cleanup are logged but not propagated.
     */
    @Override
    public void close() {
        try {
            WindowsNativeUtils.executeClear(arrPtr);
        } catch (Throwable e) {
            log.warn("Unable to clear creds array: ", e);
        }
    }
}