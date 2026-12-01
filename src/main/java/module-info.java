module plovdev.keyer {
    requires org.jspecify;
    requires org.slf4j;
    requires java.base;
    requires java.naming;

    exports org.plovdev.keyer.implementations.mac;
    exports org.plovdev.keyer.implementations.unix;
    exports org.plovdev.keyer.implementations.win;

    exports org.plovdev.keyer.exceptions;
    exports org.plovdev.keyer;
}