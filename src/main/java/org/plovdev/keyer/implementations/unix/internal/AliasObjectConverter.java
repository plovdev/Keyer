package org.plovdev.keyer.implementations.unix.internal;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.util.function.Function;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.*;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;
import static org.plovdev.keyer.utils.NativeUtils.isMemorySegmentEmpty;

public final class AliasObjectConverter implements Function<MemorySegment, String> {
    private static final Logger log = LoggerFactory.getLogger(AliasObjectConverter.class);
    public static final AliasObjectConverter INSTANCE = new AliasObjectConverter();

    private static final MethodHandle GET_ATTRIBUTES = findFunction(SECRET, "secret_retrievable_get_attributes", FunctionDescriptor.of(ADDRESS, ADDRESS));
    private static final MethodHandle HASH_TABLE_LOOKUP = findFunction(GLIB, "g_hash_table_lookup", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
    private static final MethodHandle HASH_TABLE_UNREF = findFunction(GLIB, "g_hash_table_unref", FunctionDescriptor.ofVoid(ADDRESS));

    private AliasObjectConverter() {
    }

    @Override
    public @Nullable String apply(MemorySegment secretRetrievablePtr) {
        if (isMemorySegmentEmpty(secretRetrievablePtr)) {
            return null;
        }

        MemorySegment hashTable = MemorySegment.NULL;
        try {
            hashTable = (MemorySegment) GET_ATTRIBUTES.invokeExact(secretRetrievablePtr);
            if (isMemorySegmentEmpty(hashTable)) {
                return null;
            }

            MemorySegment aliasPtr = (MemorySegment) HASH_TABLE_LOOKUP.invokeExact(hashTable, ALIAS_MEMORY_SEGMENT);
            if (isMemorySegmentEmpty(aliasPtr)) {
                return null;
            }

            return aliasPtr.reinterpret(Long.MAX_VALUE).getString(0);
        } catch (Throwable e) {
            throw new RuntimeException("Failed to extract alias from SecretRetrievable", e);
        } finally {
            if (!isMemorySegmentEmpty(hashTable)) {
                try {
                    HASH_TABLE_UNREF.invokeExact(hashTable);
                } catch (Throwable e) {
                    log.error("Unable to unref GHashTable: ", e);
                }
            }
        }
    }
}