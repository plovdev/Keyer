package example.plovdev.keyer;

import org.plovdev.keyer.Keychain;

public class Test {
    static void main() {
        Keychain keychain = Keychain.getKeychain(KeyerExample.class);
        keychain.aliases().forEach(System.out::println);
        keychain.deleteAll();
        keychain.aliases().forEach(System.out::println);
    }
}