package org.plovdev.keyer.implementations.unix.internal;

import org.plovdev.keyer.utils.NativeUtils;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SequenceLayout;
import java.lang.foreign.StructLayout;
import java.lang.invoke.VarHandle;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static java.lang.foreign.MemoryLayout.PathElement.groupElement;
import static java.lang.foreign.MemoryLayout.PathElement.sequenceElement;
import static java.lang.foreign.MemoryLayout.paddingLayout;
import static java.lang.foreign.MemoryLayout.sequenceLayout;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.ALIAS_MEMORY_SEGMENT;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.ARENA;

/**
 * Utility for creating and caching native libsecret {@code SecretSchema} structures.
 * <p>
 * Schemas are created once per application identifier and cached for reuse.
 * <p>
 * This class cannot be instantiated.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public final class SchemaCacheManager {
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
    private static final Map<String, MemorySegment> CACHED_SCHEMAS = new ConcurrentHashMap<>();

    /**
     * Private constructor to prevent instantiation.
     */
    private SchemaCacheManager() {
        throw new UnsupportedOperationException();
    }

    /**
     * Returns the native schema for the given application identifier,
     * creating and caching it if it does not exist.
     *
     * @param appId the application identifier
     * @return the native SecretSchema structure as a {@link MemorySegment}
     */
    public static MemorySegment getSchemaFor(String appId) {
        return CACHED_SCHEMAS.computeIfAbsent(appId, SchemaCacheManager::createSchema);
    }

    /**
     * Creates a new native {@code SecretSchema} structure for the given application identifier.
     *
     * @param appId the application identifier
     * @return the newly created native SecretSchema structure
     */
    private static MemorySegment createSchema(String appId) {
        MemorySegment schemaSegment = ARENA.allocate(SECRET_SCHEMA);
        SCHEMA_NAME_HANDLE.set(schemaSegment, 0L, ARENA.allocateFrom(appId));
        SCHEMA_FLAGS_HANDLE.set(schemaSegment, 0L, 0);
        SCHEMA_ATTR0_NAME_HANDLE.set(schemaSegment, 0L, ALIAS_MEMORY_SEGMENT);
        SCHEMA_ATTR0_TYPE_HANDLE.set(schemaSegment, 0L, SCHEMA_ATTRIBUTE_STRING);

        return schemaSegment;
    }
}