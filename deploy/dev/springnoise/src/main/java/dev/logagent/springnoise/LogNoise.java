package dev.logagent.springnoise;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * Produces the log traffic logagent is tested against: ordinary single-line
 * events, and — every tenth one — an exception with a cause, which Logback's
 * default console appender prints as a stack trace spanning dozens of lines.
 *
 * Nothing here configures logging. The point of the exercise is what Spring
 * Boot emits out of the box.
 */
@Component
public class LogNoise implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(LogNoise.class);

    @Override
    public void run(ApplicationArguments args) {
        // Unlike logdemo there is no web server holding the JVM open, so the
        // noise thread must not be a daemon -- with only daemon threads the
        // JVM exits the moment startup finishes, and the pod crash-loops
        // shipping one order per restart.
        Thread t = new Thread(this::loop, "log-noise");
        t.start();
    }

    private void loop() {
        for (long n = 1; ; n++) {
            log.info("order {} accepted for customer cust-{}", n, n % 7);

            if (n % 5 == 0) {
                log.warn("inventory low for sku SKU-{} ({} left)", n % 3, n % 4);
            }
            if (n % 10 == 0) {
                try {
                    reserve(n);
                } catch (RuntimeException e) {
                    log.error("order {} could not be reserved", n, e);
                }
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private void reserve(long order) {
        try {
            debitStock(order);
        } catch (IllegalStateException e) {
            throw new IllegalStateException("reservation failed for order " + order, e);
        }
    }

    private void debitStock(long order) {
        throw new IllegalStateException("stock level for order " + order + " went negative");
    }
}
