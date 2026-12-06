package org.plovdev.keyer.implementations.win.internal;

public record VerifyDialogConfig(String title, String caption) {
    static final String DEFAULT_TITLE = "Enter password:";
    static final String DEFAULT_CAPTION = "Keyer";

    static final VerifyDialogConfig DEFAULT_DIALOG = new VerifyDialogConfig(DEFAULT_TITLE, DEFAULT_CAPTION);
}