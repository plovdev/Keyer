package org.plovdev.keyer.implementations.win.internal;

/**
 * Configuration for the Windows password verification dialog.
 * <p>
 * Defines the text displayed in the native Windows credential prompt.
 *
 * @param title   the title of the dialog window
 * @param caption the caption text displayed in the dialog
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public record VerifyDialogConfig(String title, String caption) {
    static final String DEFAULT_TITLE = "Enter password:";
    static final String DEFAULT_CAPTION = "Keyer";

    static final VerifyDialogConfig DEFAULT_DIALOG = new VerifyDialogConfig(DEFAULT_TITLE, DEFAULT_CAPTION);
}