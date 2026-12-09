package org.plovdev.keyer.implementations.win.internal;

import org.jspecify.annotations.NonNull;
import org.plovdev.keyer.exceptions.*;
import org.plovdev.keyer.utils.NativeUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.plovdev.keyer.implementations.win.internal.VerifyDialogConfig.DEFAULT_CAPTION;
import static org.plovdev.keyer.implementations.win.internal.VerifyDialogConfig.DEFAULT_TITLE;
import static org.plovdev.keyer.utils.NativeUtils.createVarHandle;
import static org.plovdev.keyer.utils.NativeUtils.findFunction;

/**
 * Low-level native utilities for Windows Credential Manager access.
 * <p>
 * Provides function and constant lookup for Advapi32, Kernel32 and Ole32,
 * as well as error code mapping to Keyer exceptions.
 * <p>
 * This class cannot be instantiated.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.8-beta
 */
public final class WindowsNativeUtils {
    static final Arena SHARED = Arena.ofAuto();
    static final SymbolLookup ADVAPI32 = SymbolLookup.libraryLookup("Advapi32", SHARED);
    static final SymbolLookup KERNEL32 = SymbolLookup.libraryLookup("Kernel32", SHARED);
    static final SymbolLookup OLE32 = SymbolLookup.libraryLookup("Ole32", SHARED);

    static final MethodHandle GET_LAST_ERROR = findFunction(KERNEL32, "GetLastError", FunctionDescriptor.of(ValueLayout.JAVA_INT));
    static final MethodHandle CO_TASK_MEM_FREE = findFunction(OLE32, "CoTaskMemFree", FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));

    static final Linker.Option GET_LAST_ERROR_OPTION = Linker.Option.captureCallState("GetLastError");
    static final StructLayout CAPTURED_STATE_LAYOUT = Linker.Option.captureStateLayout();
    static final VarHandle CAPTURED_LAST_ERROR = createVarHandle(CAPTURED_STATE_LAYOUT, "GetLastError");
    static final MethodHandle STR_LEN = findFunction(KERNEL32, "lstrlenW", FunctionDescriptor.of(JAVA_INT, ADDRESS));

    static final StructLayout ATTRIBUTE_LAYOUT = MemoryLayout.structLayout(
            ADDRESS.withName("Keyword"),
            JAVA_INT.withName("Flags"),
            JAVA_INT.withName("ValueSize"),
            ADDRESS.withName("Value")
    );
    static final StructLayout CREDENTIAL_LAYOUT = MemoryLayout.structLayout(
            JAVA_INT.withName("Flags"),
            JAVA_INT.withName("Type"),
            ADDRESS.withName("TargetName"),
            ADDRESS.withName("Comment"),
            MemoryLayout.structLayout(JAVA_INT.withName("dwLowDateTime"), JAVA_INT.withName("dwHighDateTime")).withName("LastWritten"),
            JAVA_INT.withName("CredentialBlobSize"),
            MemoryLayout.paddingLayout(4),
            ADDRESS.withName("CredentialBlob"),
            JAVA_INT.withName("Persist"),
            JAVA_INT.withName("AttributeCount"),
            ADDRESS.withName("Attributes"),
            ADDRESS.withName("TargetAlias"),
            ADDRESS.withName("UserName")
    );
    static final VarHandle TARGET_NAME_HANDLE = createVarHandle(CREDENTIAL_LAYOUT, "TargetName");

    static final long ATTR_KEYWORD_OFFSET = ATTRIBUTE_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("Keyword"));
    static final long ATTR_FLAGS_OFFSET = ATTRIBUTE_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("Flags"));
    static final long ATTR_VALUE_SIZE_OFFSET = ATTRIBUTE_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("ValueSize"));
    static final long ATTR_VALUE_OFFSET = ATTRIBUTE_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("Value"));

    static final long ATTR_COUNT_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("AttributeCount"));
    static final long ATTRIBUTES_OFFSET = CREDENTIAL_LAYOUT.byteOffset(MemoryLayout.PathElement.groupElement("Attributes"));

    static final MethodHandle CRED_FREE = findFunction(ADVAPI32, "CredFree", FunctionDescriptor.ofVoid(ADDRESS));

    //====ERROR CODES====\\
    static final int SUCCESS = 0;
    static final int NOT_FOUND = 1168;
    static final int INVALID_FLAGS = 1004;
    static final int NO_SUCH_LOGON_SESSION = 1312;
    static final int ACCESS_DENIED = 5;
    static final int ACCOUNT_BLOCKED = 1909;
    static final int INVALID_PARAMETER = 87;
    static final int ALREADY_EXISTS = 1310;
    static final int CALL_NOT_IMPLEMENTED = 120;
    static final int LOGON_FAILURE = 1326;
    static final int ACCOUNT_RESTRICTION = 1327;
    static final int ERROR_CANCELLED = 1223;
    private static final Logger log = LoggerFactory.getLogger(WindowsNativeUtils.class);

    /**
     * Private constructor to prevent instantiation.
     */
    private WindowsNativeUtils() {
        throw new UnsupportedOperationException();
    }

    /**
     * Builds a credential target name in the form {@code appId:alias}.
     *
     * @param arena the arena used to allocate native memory
     * @param appId the application identifier
     * @param alias the account name
     * @return the encoded target name as a {@link MemorySegment}
     */
    static MemorySegment allocateTargetName(@NonNull Arena arena, String appId, String alias) {
        return arena.allocateFrom(appId + ":" + alias, StandardCharsets.UTF_16LE);
    }

    /**
     * Frees native memory allocated by the Windows API.
     *
     * @param pointer the pointer to free
     * @throws KeyerException if the memory cannot be freed
     */
    static void freeMemory(MemorySegment pointer) {
        try {
            CO_TASK_MEM_FREE.invokeExact(pointer);
        } catch (Throwable e) {
            throw new KeyerException("Unable to free memory: ", e);
        }
    }

    /**
     * Retrieves last error code from Windows API.
     *
     * @param lastError the captured call state segment
     * @return last error code
     */
    static int getLastError(MemorySegment lastError) {
        return (int) CAPTURED_LAST_ERROR.get(lastError, 0L);
    }

    /**
     * Throws the appropriate exception for the given Windows error code.
     * <p>
     * Codes {@code 0}, {@code NOT_FOUND} and {@code ALREADY_EXISTS} are treated
     * as successful and do not throw.
     *
     * @param status operation status code
     * @throws AccessDeniedException                     if access is denied
     * @throws AccountBlockedException                   if the account is blocked
     * @throws IllegalArgumentException                  if the parameter or flags are invalid
     * @throws UnsupportedOperationException             if the call is not implemented
     * @throws VerificationFailedException               if verification fails
     * @throws VerificationPasswordNotSpecifiedException if no verification password is configured
     * @throws IllegalStateException                     if the logon session does not exist
     * @throws AuthenticationCanceledException           if the user cancels authentication
     * @throws KeyerException                            for any other unknown error code
     */
    static void throwException(int status) {
        switch (status) {
            // not throw, skip
            case SUCCESS, NOT_FOUND, ALREADY_EXISTS:
                break;
            case ACCESS_DENIED:
                throw new AccessDeniedException("Windows access denied");
            case ACCOUNT_BLOCKED:
                throw new AccountBlockedException("Account blocked");
            case INVALID_PARAMETER:
                throw new IllegalArgumentException();
            case CALL_NOT_IMPLEMENTED:
                throw new UnsupportedOperationException("Call not implemented");
            case LOGON_FAILURE:
                throw new VerificationFailedException("Verification password is incorrect");
            case ACCOUNT_RESTRICTION:
                throw new VerificationPasswordNotSpecifiedException("Password not installed");
            case NO_SUCH_LOGON_SESSION:
                throw new IllegalStateException("Current logon session does not exist");
            case INVALID_FLAGS:
                throw new IllegalArgumentException("Invalid flags in parameters");
            case ERROR_CANCELLED:
                throw new AuthenticationCanceledException("User has cancelled the authentication");
            default:
                throw new KeyerException(String.format("Failed to get password (Code: %d)", status));
        }
    }

    /**
     * Loads the verification dialog configuration from a resource file.
     * <p>
     * If the configuration file is not found, the default configuration is returned.
     *
     * @return the loaded or default {@link VerifyDialogConfig}
     */
    static VerifyDialogConfig loadVerifyDialogConfig() {
        String fileName = "wcm-verify-dialog.config";
        ClassLoader cl = Thread.currentThread().getContextClassLoader();
        InputStream configStream = (cl != null) ? cl.getResourceAsStream(fileName) : ClassLoader.getSystemResourceAsStream(fileName);

        if (configStream == null) {
            return VerifyDialogConfig.DEFAULT_DIALOG;
        }

        try (configStream) {
            Properties dialogConfig = new Properties();
            dialogConfig.load(configStream);

            return new VerifyDialogConfig(dialogConfig.getProperty("dialog.title", DEFAULT_TITLE), dialogConfig.getProperty("dialog.caption", DEFAULT_CAPTION));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Frees native memory allocated by the Windows API.
     *
     * @param toClear the native memory segments to free
     * @throws Throwable if a native call fails
     */
    static void executeClear(MemorySegment @NonNull ... toClear) throws Throwable {
        for (MemorySegment segment : toClear) {
            if (segment != null) {
                if (!NativeUtils.isMemorySegmentEmpty(segment)) {
                    CRED_FREE.invokeExact(segment);
                }
            }
        }
    }

    /**
     * Reads the {@code AUTH_METHOD} attribute from the given credential.
     * <p>
     * If the stored authentication method is {@code PASSWORD}, the native
     * password dialog is shown and the entered password is verified.
     *
     * @param credential the native credential structure
     */
    static void checkAuthenticationMethod(@NonNull MemorySegment credential) {
        int attrCount = credential.get(JAVA_INT, ATTR_COUNT_OFFSET);
        MemorySegment attrsPtr = credential.get(ADDRESS, ATTRIBUTES_OFFSET);

        if (attrCount > 0 && attrsPtr != MemorySegment.NULL) {
            MemorySegment attr = attrsPtr.reinterpret(ATTRIBUTE_LAYOUT.byteSize());
            int valSize = attr.get(JAVA_INT, ATTR_VALUE_SIZE_OFFSET);
            MemorySegment valPtr = attr.get(ADDRESS, ATTR_VALUE_OFFSET);

            if (valSize > 0 && valPtr != MemorySegment.NULL) {
                byte[] attrBytes = valPtr.reinterpret(valSize).toArray(ValueLayout.JAVA_BYTE);
                int authMethod = ByteBuffer.wrap(attrBytes).order(ByteOrder.LITTLE_ENDIAN).getInt();
                if (authMethod == 0) {
                    log.debug("No authentication method");
                } else if (authMethod == 1) {
                    log.debug("Auth method is password.");
                    WindowsPasswordPromptUI.showInputPasswordDialog().ifPresent(WindowsPasswordCheckerImpl::checkPassword);
                } else {
                    log.debug("Unknown authentication method: {}", authMethod);
                }
            }
        }
    }

    /**
     * Calculates the byte length of a null-terminated UTF-16LE string in native memory.
     *
     * @param str the native string segment
     * @return the length in bytes, including the null terminator, or 0 if the segment is empty
     * @throws Throwable if a native call fails
     */
    static int getStrLength(MemorySegment str) throws Throwable {
        if (NativeUtils.isMemorySegmentEmpty(str)) {
            return 0;
        }

        int charCount = (int) STR_LEN.invokeExact(str);
        return (charCount + 1) * Character.BYTES;
    }
}