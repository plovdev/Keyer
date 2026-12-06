package org.plovdev.keyer.implementations.win.internal;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.MemorySegment;

public record CredsArray(MemorySegment arrPtr, int count) implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(CredsArray.class);

    @Override
    public void close() {
        try {
            WindowsNativeUtils.executeClear(arrPtr);
        } catch (Throwable e) {
            log.warn("Unable to clear creds array: ", e);
        }
    }
}