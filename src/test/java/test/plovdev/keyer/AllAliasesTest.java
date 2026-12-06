package test.plovdev.keyer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.plovdev.keyer.Keychain;

import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

public class AllAliasesTest {
    private static final class TestApp {}
    private static final class OtherTestApp {}

    private Keychain keychain;

    @BeforeEach
    void setUp() {
        keychain = Keychain.getKeychain(TestApp.class);
        keychain.deleteAll();
    }

    @AfterEach
    void tearDown() {
        if (keychain != null) {
            keychain.deleteAll();
        }
    }

    @Test
    void shouldReturnEmptySetWhenEmpty() {
        Set<String> aliases = keychain.aliases();

        assertNotNull(aliases);
        assertTrue(aliases.isEmpty());
    }

    @Test
    void shouldReturnAllAliasesForAppId() {
        keychain.setPassword("alpha", "secret-1".getBytes(StandardCharsets.UTF_16LE));
        keychain.setPassword("beta", "secret-2".getBytes(StandardCharsets.UTF_16LE));
        keychain.setPassword("gamma", "secret-3".getBytes(StandardCharsets.UTF_16LE));

        Set<String> aliases = keychain.aliases();

        assertEquals(Set.of("alpha", "beta", "gamma"), aliases);
    }

    @Test
    void shouldIsolateAliasesBetweenDifferentClasses() {
        Keychain otherKeychain = Keychain.getKeychain(OtherTestApp.class);
        otherKeychain.deleteAll();

        try {
            keychain.setPassword("main-alias", "123".getBytes(StandardCharsets.UTF_16LE));
            otherKeychain.setPassword("foreign-alias", "456".getBytes(StandardCharsets.UTF_16LE));

            assertEquals(Set.of("main-alias"), keychain.aliases());
            assertEquals(Set.of("foreign-alias"), otherKeychain.aliases());
        } finally {
            otherKeychain.deleteAll();
        }
    }

    @Test
    void shouldDeleteAllAliases() {
        keychain.setPassword("first", "pass1".getBytes(StandardCharsets.UTF_16LE));
        keychain.setPassword("second", "pass2".getBytes(StandardCharsets.UTF_16LE));
        assertEquals(2, keychain.aliases().size());

        keychain.deleteAll();

        assertTrue(keychain.aliases().isEmpty());
        assertDoesNotThrow(() -> keychain.deleteAll());
    }
}