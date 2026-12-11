package test.plovdev.keyer;

import org.junit.jupiter.api.*;
import org.plovdev.keyer.Keychain;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class EnhancedKeyerTest {
    private static final String APP_ID = UUID.randomUUID().toString();
    private static final String ALIAS = "Keyer";

    private static final Keychain keychain = Keychain.getKeychain(APP_ID);
    private static final Logger log = LoggerFactory.getLogger(EnhancedKeyerTest.class);

    @Order(1)
    @Test
    void testInitialState() {
        keychain.deletePassword(ALIAS);
        assertNull(keychain.getPassword(ALIAS), "Password must be empty");
    }

    @Order(2)
    @Test
    void testSetAndOverwritePassword() {
        char[] firstPass = "first_pass".toCharArray();
        char[] secondPass = "second_pass".toCharArray();

        assertDoesNotThrow(() -> keychain.setPassword(ALIAS, firstPass));
        assertDoesNotThrow(() -> keychain.setPassword(ALIAS, secondPass));

        assertArrayEquals(secondPass, keychain.getPassword(ALIAS));
    }

    @Order(3)
    @Test
    void testDeleteAndVerify() {
        assertDoesNotThrow(() -> keychain.deletePassword(ALIAS));
        assertNull(keychain.getPassword(ALIAS));
    }

    @Order(4)
    @Test
    void testDeleteNonExistent() {
        assertDoesNotThrow(() -> keychain.deletePassword(ALIAS));
    }

    @Test
    void testConcurrentAccess() throws InterruptedException {
        String appId = "KeyerConcurrencyTestApp";
        Keychain keychain = Keychain.getKeychain(appId);
        String sharedAlias = "shared-toctou-alias";

        int threads = 8;
        int iterations = 8;

        try (ExecutorService executor = Executors.newFixedThreadPool(threads)) {
            CountDownLatch startLatch = new CountDownLatch(1);
            CountDownLatch doneLatch = new CountDownLatch(threads);
            ConcurrentLinkedQueue<Throwable> errors = new ConcurrentLinkedQueue<>();

            for (int t = 0; t < threads; t++) {
                final int threadId = t;
                executor.submit(() -> {
                    try {
                        startLatch.await();
                        for (int i = 0; i < iterations; i++) {
                            byte[] sharedSecret = ("shared-" + threadId + "-" + i).getBytes(StandardCharsets.UTF_8);
                            keychain.setPassword(sharedAlias, sharedSecret);
                            assertNotNull(keychain.getRawPassword(sharedAlias));

                            String privateAlias = "worker-" + threadId + "-" + i;
                            byte[] privateSecret = ("secret-" + threadId + "-" + i).getBytes(StandardCharsets.UTF_8);
                            keychain.setPassword(privateAlias, privateSecret);

                            byte[] readBack = keychain.getRawPassword(privateAlias);
                            assertArrayEquals(privateSecret, readBack, "Data mismatch on " + privateAlias);

                            keychain.deletePassword(privateAlias);
                            assertNull(keychain.getRawPassword(privateAlias), "Alias was not deleted: " + privateAlias);

                            if (i % 5 == 0) {
                                Set<String> aliases = keychain.aliases();
                                assertFalse(aliases.isEmpty());
                            }
                        }
                    } catch (Throwable ex) {
                        errors.add(ex);
                    } finally {
                        doneLatch.countDown();
                    }
                });
            }

            startLatch.countDown();
            assertTrue(doneLatch.await(60, TimeUnit.SECONDS), "Test timed out");

            if (!errors.isEmpty()) {
                log.error("Error: ", errors.peek());
                fail("Caught " + errors.size() + " errors during concurrent execution. First: " + errors.peek());
            }
        } finally {
            keychain.deleteService();
        }
    }

    @AfterAll
    static void cleanup() {
        keychain.deletePassword(ALIAS);
    }
}