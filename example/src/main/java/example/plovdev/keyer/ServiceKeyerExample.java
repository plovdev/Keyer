package example.plovdev.keyer;

import org.plovdev.keyer.Keychain;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Set;

/**
 * Example demonstrating bulk password management for a service.
 * <p>
 * Shows how to generate multiple passwords, retrieve a list of all stored
 * aliases, and delete all entries associated with the application.
 *
 * @author PlovDev
 * @version 1.9
 * @since 1.9
 */
public class ServiceKeyerExample {
    private static final Logger log = LoggerFactory.getLogger(ServiceKeyerExample.class);

    /**
     * Executes the bulk password management demonstration.
     * <p>
     * Generates random passwords for 10 users, prints the stored aliases,
     * and then deletes all entries for this service.
     */
    static void main() {
        Keychain keychain = Keychain.getKeychain(ServiceKeyerExample.class);
        SecureRandom random = new SecureRandom();

        String baseAlias = "user-";
        for (int i = 1; i <= 10; i++) {
            byte[] password = new byte[32];
            try {
                random.nextBytes(password);
                String alias = baseAlias + i;
                keychain.setPassword(alias, password);
            } finally {
                Arrays.fill(password, (byte) 0);
            }
        }
        log.info("Generated passwords for 10 users");

        Set<String> aliases = keychain.aliases();
        log.info("Found {} aliases in service", aliases.size());
        aliases.forEach(System.out::println);
        System.out.println();

        log.info("Delete this service");
        keychain.deleteService();

        int size = keychain.aliases().size();
        if (size == 0) {
            log.info("No aliases in service");
        } else {
            log.info("Oops, the bug has occurred, number of aliases: {}", size);
        }
    }
}