package dev.logagent.logdemo;

import java.time.Duration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

import jakarta.servlet.http.HttpServletRequest;

@RestController
public class Gateway {
    private static final Logger log = LoggerFactory.getLogger(Gateway.class);

    private final String upstream;
    private final RestClient client;

    Gateway(@Value("${logdemo.upstream:}") String upstream) {
        this.upstream = upstream;
        this.client = RestClient.builder().build();
        if (!upstream.isBlank()) {
            log.info("gateway forwarding to {}", upstream);
        }
    }

    @GetMapping("/gw/**")
    public ResponseEntity<String> forward(HttpServletRequest request) {
        if (upstream.isBlank()) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body("no upstream configured\n");
        }
        String tail = request.getRequestURI().substring("/gw".length());
        return call(tail.isEmpty() ? "/" : tail);
    }

    @GetMapping("/chain")
    public ResponseEntity<String> chain() {
        if (upstream.isBlank()) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body("no upstream configured\n");
        }
        ResponseEntity<String> first = call("/ok");
        ResponseEntity<String> second = call("/missing");
        return ResponseEntity.ok("chain " + first.getStatusCode().value() + " "
                + second.getStatusCode().value() + "\n");
    }

    private ResponseEntity<String> call(String path) {
        String url = UriComponentsBuilder.fromUriString(upstream).path(path).build().toUriString();
        long started = System.nanoTime();
        try {
            ResponseEntity<String> response = client.get()
                    .uri(url)
                    .retrieve()
                    .onStatus(status -> true, (req, res) -> { })
                    .toEntity(String.class);

            long ms = Duration.ofNanos(System.nanoTime() - started).toMillis();
            if (response.getStatusCode().isError()) {
                log.warn("upstream {} answered {} in {}ms", url, response.getStatusCode().value(),
                        ms);
            } else {
                log.info("upstream {} answered {} in {}ms", url, response.getStatusCode().value(),
                        ms);
            }
            return ResponseEntity.status(response.getStatusCode())
                    .body(response.getBody() == null ? "" : response.getBody());
        } catch (RuntimeException e) {
            log.error("cannot reach upstream {}", url, e);
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body("bad gateway\n");
        }
    }
}
