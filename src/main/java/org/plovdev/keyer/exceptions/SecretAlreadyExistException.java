package org.plovdev.keyer.exceptions;

public class SecretAlreadyExistException extends KeyerException {
    public SecretAlreadyExistException() {
    }

    public SecretAlreadyExistException(String message) {
        super(message);
    }

    public SecretAlreadyExistException(String message, Throwable cause) {
        super(message, cause);
    }

    public SecretAlreadyExistException(Throwable cause) {
        super(cause);
    }
}