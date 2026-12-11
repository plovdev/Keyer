package org.plovdev.keyer.implementations.win.internal;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.plovdev.keyer.AuthorizationMethod;
import org.plovdev.keyer.exceptions.KeyerException;
import org.plovdev.keyer.utils.CharactersUtils;
import org.plovdev.keyer.utils.NativeUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.plovdev.keyer.implementations.win.internal.WindowsNativeUtils.*;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

/**
 * Windows Credential Manager native interface using Windows API.
 * <p>
 * Provides direct access to Windows Vault for storing, retrieving and deleting
 * generic credentials via CredReadW/CredWriteW/CredDeleteW functions.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.0
 */
public final class WindowsKeychainNative {
    private static final Logger log = LoggerFactory.getLogger(WindowsKeychainNative.class);

    private static final int CRED_TYPE_GENERIC = 1;
    private static final int CRED_PERSIST_LOCAL_MACHINE = 2;
    private static final String AUTHENTICATION_METHOD = "AUTH_METHOD";

    private static final MethodHandle GET_PASSWORD = findFunction(ADVAPI32, "CredReadW", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS), GET_LAST_ERROR_OPTION);
    private static final MethodHandle SET_PASSWORD = findFunction(ADVAPI32, "CredWriteW", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT), GET_LAST_ERROR_OPTION);
    private static final MethodHandle DELETE_PASSWORD = findFunction(ADVAPI32, "CredDeleteW", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT), GET_LAST_ERROR_OPTION);
    private static final MethodHandle CRED_ENUMERATE = findFunction(ADVAPI32, "CredEnumerateW", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS), GET_LAST_ERROR_OPTION);

    private static final long TYPE_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("Type"));
    private static final long TARGET_NAME_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("TargetName"));
    private static final long USER_NAME_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("UserName"));
    private static final long CRED_BLOB_SIZE_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("CredentialBlobSize"));
    private static final long CRED_BLOB_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("CredentialBlob"));
    private static final long PERSIST_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("Persist"));

    /**
     * Private constructor to prevent instantiation.
     */
    private WindowsKeychainNative() {
        throw new UnsupportedOperationException();
    }

    /**
     * Retrieves a password as a char array.
     * <p>
     * Converts the raw UTF-16LE byte data from Windows Credential Manager
     * to a char array. The raw byte array is zeroed immediately after conversion.
     *
     * @param appId the application identifier (service name).
     * @param alias the credential alias (account name).
     * @return password as char array (UTF-16LE encoded), or {@code null} if not found.
     * @throws KeyerException if a native call fails
     */
    public static char @Nullable [] getPassword(String appId, String alias) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);

        byte[] rawPassword = getRawPassword(appId, alias);
        if (rawPassword == null) {
            return null;
        }

        try {
            return CharactersUtils.bytesToCharsUTF_16LE(rawPassword);
        } finally {
            Arrays.fill(rawPassword, (byte) 0);
        }
    }

    /**
     * Retrieves a password as a byte array directly from Windows Credential Manager.
     * <p>
     * Performs a synchronous lookup using {@code CredReadW} with the
     * {@link #CRED_TYPE_GENERIC} credential type.
     *
     * @param appId the application identifier.
     * @param alias the credential alias.
     * @return password as byte array, or {@code null} if not found.
     * @throws KeyerException if the Windows API call fails.
     */
    public static byte @Nullable [] getRawPassword(String appId, String alias) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);

        try (var arena = Arena.ofConfined()) {
            MemorySegment targetSegment = allocateTargetName(arena, appId, alias);
            MemorySegment credPtrSegment = arena.allocate(ADDRESS);

            MemorySegment lastError = arena.allocate(CAPTURED_STATE_LAYOUT);
            int status = (int) GET_PASSWORD.invokeExact(lastError, targetSegment, CRED_TYPE_GENERIC, 0, credPtrSegment);
            if (status == 0) {
                int errorCode = getLastError(lastError);
                if (errorCode == NOT_FOUND) return null;
                throwException(errorCode);
            }

            MemorySegment itemRef = credPtrSegment.get(ADDRESS, 0);
            if (itemRef == MemorySegment.NULL) {
                throw new KeyerException("CredRead returned NULL pointer");
            }

            try {
                MemorySegment credential = itemRef.reinterpret(CREDENTIAL_LAYOUT.byteSize());
                checkAuthenticationMethod(credential);

                int blobSize = credential.get(JAVA_INT, CRED_BLOB_SIZE_OFFSET);
                if (blobSize <= 0) {
                    return new byte[0];  // Empty password
                }

                MemorySegment blobPtr = credential.get(ADDRESS, CRED_BLOB_OFFSET);
                if (blobPtr == MemorySegment.NULL) {
                    throw new KeyerException("Credential blob is NULL");
                }

                MemorySegment blob = blobPtr.reinterpret(blobSize);
                log.debug("Password received successfully");
                return blob.toArray(ValueLayout.JAVA_BYTE);
            } finally {
                executeClear(itemRef);
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to receive password", t);
        }
    }

    /**
     * Stores a password from a char array.
     * <p>
     * Converts the char array to UTF-16LE bytes and delegates
     * to {@link #setPassword(String, String, byte[], AuthorizationMethod)}.
     * The char array is zeroed after conversion.
     *
     * @param appId       the application identifier.
     * @param alias       the credential alias.
     * @param newPassword the password to store (UTF-16LE encoded).
     * @param method      the authorization method.
     * @throws KeyerException if a native call fails
     */
    public static void setPassword(String appId, String alias, char[] newPassword, AuthorizationMethod method) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);
        Objects.requireNonNull(newPassword);

        byte[] passBytes = CharactersUtils.charsUTF_16LEToBytes(newPassword);
        try {
            setPassword(appId, alias, passBytes, method);
        } finally {
            Arrays.fill(passBytes, (byte) 0);
        }
    }

    /**
     * Stores or updates a password in Windows Credential Manager.
     * <p>
     * If a credential with the same target name already exists,
     * it will be overwritten automatically by Windows.
     * <p>
     * Credentials are persisted locally for the current machine
     * ({@link #CRED_PERSIST_LOCAL_MACHINE}).
     *
     * @param appId       the application identifier.
     * @param alias       the credential alias.
     * @param newPassword the password as byte array.
     * @param method      the authorization method.
     * @throws KeyerException if the Windows API call fails.
     */
    public static void setPassword(String appId, String alias, byte[] newPassword, AuthorizationMethod method) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);
        Objects.requireNonNull(newPassword);

        try (var arena = Arena.ofConfined()) {
            MemorySegment targetSegment = allocateTargetName(arena, appId, alias);
            MemorySegment passwordSegment = arena.allocateFrom(ValueLayout.JAVA_BYTE, newPassword);
            try {
                MemorySegment credential = arena.allocate(CREDENTIAL_LAYOUT);
                credential.set(JAVA_INT, TYPE_OFFSET, CRED_TYPE_GENERIC);
                credential.set(ADDRESS, TARGET_NAME_OFFSET, targetSegment);
                credential.set(ADDRESS, USER_NAME_OFFSET, targetSegment);
                credential.set(JAVA_INT, CRED_BLOB_SIZE_OFFSET, newPassword.length);
                credential.set(ADDRESS, CRED_BLOB_OFFSET, passwordSegment);
                credential.set(JAVA_INT, PERSIST_OFFSET, CRED_PERSIST_LOCAL_MACHINE);

                byte[] authMethodBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(AuthorizationMethod.getMethodNumber(method)).array();
                MemorySegment attrSegment = arena.allocate(ATTRIBUTE_LAYOUT);
                MemorySegment keywordSeg = arena.allocateFrom(AUTHENTICATION_METHOD, StandardCharsets.UTF_16LE);
                MemorySegment valueSeg = arena.allocateFrom(ValueLayout.JAVA_BYTE, authMethodBytes);
                attrSegment.set(ADDRESS, ATTR_KEYWORD_OFFSET, keywordSeg);
                attrSegment.set(JAVA_INT, ATTR_FLAGS_OFFSET, 0);
                attrSegment.set(JAVA_INT, ATTR_VALUE_SIZE_OFFSET, authMethodBytes.length);
                attrSegment.set(ADDRESS, ATTR_VALUE_OFFSET, valueSeg);

                credential.set(JAVA_INT, ATTR_COUNT_OFFSET, 1);
                credential.set(ADDRESS, ATTRIBUTES_OFFSET, attrSegment);

                MemorySegment lastError = arena.allocate(CAPTURED_STATE_LAYOUT);
                int setStatus = (int) SET_PASSWORD.invokeExact(lastError, credential, 0);
                if (setStatus == 0) {
                    throwException(getLastError(lastError));
                }
                log.debug("Password stored successfully");
            } finally {
                passwordSegment.fill((byte) 0);
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to store password", t);
        }
    }

    /**
     * Deletes a credential from Windows Credential Manager.
     * <p>
     * If the credential does not exist, the operation
     * succeeds silently.
     *
     * @param appId the application identifier.
     * @param alias the credential alias.
     * @throws KeyerException if the Windows API call fails.
     */
    public static void deletePassword(String appId, String alias) {
        Objects.requireNonNull(appId);
        Objects.requireNonNull(alias);

        try (var arena = Arena.ofConfined()) {
            deletePassword(arena, allocateTargetName(arena, appId, alias));
            log.debug("Password {} was deleted", alias);
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable t) {
            throw new KeyerException("Unable to delete password", t);
        }
    }

    /**
     * Retrieves all alias names stored in Windows Credential Manager for the given application.
     *
     * @param appId the application identifier
     * @return a set of all stored alias names, or an empty set if none exist
     * @throws KeyerException if the Windows API call fails
     */
    public static @NonNull Set<String> getAllAliases(String appId) {
        Objects.requireNonNull(appId);
        Set<String> aliases = new HashSet<>();

        try (Arena arena = Arena.ofConfined();
             CredsArray array = prepareCredsArray(arena, appId)) {
            List<MemorySegment> segments = getAllTargetNames(array);
            if (segments.isEmpty()) {
                log.debug("Aliases in {} is empty", appId);
                return aliases;
            }
            for (MemorySegment segment : segments) {
                if (!NativeUtils.isMemorySegmentEmpty(segment)) {
                    String targetName = segment.getString(0L, StandardCharsets.UTF_16LE);
                    if (targetName != null && !targetName.isBlank()) {
                        String alias = targetName.substring(targetName.indexOf(':') + 1);
                        aliases.add(alias);
                    }
                }
            }
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable e) {
            throw new KeyerException("Unable to select all aliases", e);
        }

        if (!aliases.isEmpty()) {
            log.debug("Collected {} aliases from {}", aliases.size(), appId);
        }
        return aliases;
    }

    /**
     * Deletes all credentials associated with the given application from Windows Credential Manager.
     * <p>
     * If no credentials exist, the operation succeeds silently.
     *
     * @param appId the application identifier
     * @throws KeyerException if the Windows API call fails
     */
    public static void deleteAll(String appId) {
        Objects.requireNonNull(appId);

        try (Arena arena = Arena.ofConfined();
             CredsArray array = prepareCredsArray(arena, appId)) {
            synchronized (WindowsKeychainNative.class) {
                List<MemorySegment> segments = getAllTargetNames(array);
                if (segments.isEmpty()) {
                    log.debug("No found to delete, appId: {}", appId);
                    return;
                }

                for (MemorySegment segment : segments) {
                    deletePassword(arena, segment);
                }
            }
            log.debug("All passwords in {} were deleted", appId);
        } catch (KeyerException e) {
            throw e;
        } catch (Throwable e) {
            throw new KeyerException("Unable to delete all in appId " + appId, e);
        }
    }

    /**
     * Deletes a specific credential by its target name.
     *
     * @param arena      the arena used to allocate native memory
     * @param targetName the native target name of the credential to delete
     * @throws KeyerException if the Windows API call fails
     * @throws Throwable      if a native call fails
     */
    private static void deletePassword(@NonNull Arena arena, MemorySegment targetName) throws Throwable {
        MemorySegment lastError = arena.allocate(CAPTURED_STATE_LAYOUT);
        int delStatus = (int) DELETE_PASSWORD.invokeExact(lastError, targetName, CRED_TYPE_GENERIC, 0);
        if (delStatus == 0) {
            throwException(getLastError(lastError));
        }
    }

    /**
     * Extracts the target names from the given native credentials array.
     *
     * @param array the native credentials array
     * @return a list of target name segments, or an empty list if none found
     * @throws Throwable if a native call fails
     */
    private static @NonNull List<MemorySegment> getAllTargetNames(@NonNull CredsArray array) throws Throwable {
        List<MemorySegment> targetNames = new ArrayList<>();
        for (int i = 0; i < array.count(); i++) {
            MemorySegment itemPtr = array.arrPtr().getAtIndex(ADDRESS, i).reinterpret(CREDENTIAL_LAYOUT.byteSize());
            MemorySegment targetNameSegment = (MemorySegment) TARGET_NAME_HANDLE.get(itemPtr, 0L);
            if (!NativeUtils.isMemorySegmentEmpty(targetNameSegment)) {
                targetNames.add(targetNameSegment.reinterpret(getStrLength(targetNameSegment)));
            }
        }
        return targetNames;
    }

    /**
     * Enumerates credentials for the given application and wraps them in a {@link CredsArray}.
     *
     * @param arena the arena used to allocate native memory
     * @param appId the application identifier
     * @return a {@link CredsArray} containing the enumerated credentials
     * @throws KeyerException if the Windows API call fails
     * @throws Throwable      if a native call fails
     */
    private static @NonNull CredsArray prepareCredsArray(@NonNull Arena arena, String appId) throws Throwable {
        MemorySegment lastError = arena.allocate(CAPTURED_STATE_LAYOUT);
        MemorySegment countSegment = arena.allocate(JAVA_INT);
        MemorySegment pCredsArray = arena.allocate(ADDRESS);
        int status = (int) CRED_ENUMERATE.invokeExact(lastError, allocateTargetName(arena, appId, "*"), 0, countSegment, pCredsArray);
        if (status == 0) {
            throwException(getLastError(lastError));
            return new CredsArray(MemorySegment.NULL, 0);
        }
        int count = countSegment.get(JAVA_INT, 0L);
        MemorySegment arrPtr = pCredsArray.get(ADDRESS, 0L).reinterpret(count * ADDRESS.byteSize());
        return new CredsArray(arrPtr, count);
    }
}