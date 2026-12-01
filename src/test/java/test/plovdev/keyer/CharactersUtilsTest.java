package test.plovdev.keyer;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.plovdev.keyer.utils.CharactersUtils;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class CharactersUtilsTest {
    @ParameterizedTest
    @ValueSource(strings = {"", "a", "password", "密码🔐пароль😀", "\u0000", "😀"})
    void utf16le_roundTrip(@NonNull String s) {
        char[] chars = s.toCharArray();
        byte[] bytes = CharactersUtils.charsUTF_16LEToBytes(chars);
        assertArrayEquals(chars, CharactersUtils.bytesToCharsUTF_16LE(bytes), "round-trip: " + s);
    }

    @Test
    void utf16le_matchesStandard() {
        char[] chars = "hi".toCharArray();
        assertArrayEquals("hi".getBytes(StandardCharsets.UTF_16LE),
                CharactersUtils.charsUTF_16LEToBytes(chars));
    }

    @Test
    void utf16le_oddLength_replaced() {
        char[] result = CharactersUtils.bytesToCharsUTF_16LE(new byte[]{0x41});
        assertEquals(1, result.length);
        assertEquals('\uFFFD', result[0]);
    }

    @Test
    void utf16le_nullInput() {
        assertThrows(NullPointerException.class, () -> CharactersUtils.charsUTF_16LEToBytes(null));
        assertThrows(NullPointerException.class, () -> CharactersUtils.bytesToCharsUTF_16LE(null));
    }

    @Test
    void utf16le_surrogatePair() {
        char[] emoji = "😀".toCharArray();
        assertEquals(2, emoji.length);
        byte[] bytes = CharactersUtils.charsUTF_16LEToBytes(emoji);
        assertEquals(4, bytes.length);
        assertArrayEquals(emoji, CharactersUtils.bytesToCharsUTF_16LE(bytes));
    }

    @Test
    void constructors_private() throws Exception {
        var ctor = CharactersUtils.class.getDeclaredConstructor();
        ctor.setAccessible(true);
        var ex = assertThrows(java.lang.reflect.InvocationTargetException.class, ctor::newInstance);
        assertInstanceOf(UnsupportedOperationException.class, ex.getCause());
    }
}