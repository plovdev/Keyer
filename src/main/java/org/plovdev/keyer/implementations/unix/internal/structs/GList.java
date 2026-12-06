package org.plovdev.keyer.implementations.unix.internal.structs;

import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.util.Iterator;
import java.util.NoSuchElementException;
import java.util.function.Function;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.GLIB;
import static org.plovdev.keyer.implementations.unix.internal.UnixNativeUtils.GOBJECT;
import static org.plovdev.keyer.utils.NativeUtils.*;

public class GList<T> implements Iterable<T>, Iterator<T>, AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(GList.class);

    private static final MemorySegment GOBJ_UNREF = findRawFunction(GOBJECT, "g_object_unref");
    private static final MethodHandle FREE_GLIST = findFunction(GLIB, "g_list_free_full", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
    private static final StructLayout GLIST_STRUCT = MemoryLayout.structLayout(ADDRESS.withName("data"), ADDRESS.withName("next"), ADDRESS);

    private static final VarHandle DATA_HANDLE = createVarHandle(GLIST_STRUCT, "data");
    private static final VarHandle NEXT_HANDLE = createVarHandle(GLIST_STRUCT, "next");

    private final MemorySegment headGlistPtr;
    private MemorySegment currentNode;
    private final Function<MemorySegment, T> objectConverter;

    public GList(MemorySegment glistPtr, Function<MemorySegment, T> objectConverter) {
        this.headGlistPtr = glistPtr;
        this.objectConverter = objectConverter;

        currentNode = glistPtr;
    }

    public MemorySegment getGlistPtr() {
        return headGlistPtr;
    }

    @Override
    public @NonNull Iterator<T> iterator() {
        return this;
    }

    @Override
    public boolean hasNext() {
        return !isMemorySegmentEmpty(currentNode);
    }

    @Override
    public T next() {
        if (!hasNext()) {
            throw new NoSuchElementException();
        }

        MemorySegment node = currentNode.reinterpret(GLIST_STRUCT.byteSize());
        MemorySegment data = (MemorySegment) DATA_HANDLE.get(node, 0L);
        currentNode = (MemorySegment) NEXT_HANDLE.get(node, 0L);

        return objectConverter.apply(data);
    }

    @Override
    public void close() {
        try {
            FREE_GLIST.invokeExact(headGlistPtr, GOBJ_UNREF);
        } catch (Throwable e) {
            log.error("Unable to cleanup GList: ", e);
        }
    }
}