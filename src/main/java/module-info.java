module plovdev.keyer {
    requires static org.jspecify;
    requires org.slf4j;

    exports org.plovdev.keyer.implementations.mac;
    exports org.plovdev.keyer.implementations.unix;
    exports org.plovdev.keyer.implementations.win;

    exports org.plovdev.keyer.exceptions;
    exports org.plovdev.keyer;
}