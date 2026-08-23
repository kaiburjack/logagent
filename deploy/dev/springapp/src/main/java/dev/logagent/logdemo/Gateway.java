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

/**
 * Forwards to another instance of this application, so that the mesh has
 * service-to-service traffic in it rather than only calls arriving from
 * outside.
 *
 * <p>The point is the sidecars. A request straight to logdemo produces one
 * access log line, on the way in. The same request through here produces four:
 * inbound to the gateway, outbound from the gateway, inbound to logdemo, and
 * the response back through both -- and the outbound half is the one a
 * single-service cluster never exercises, because nothing was calling anything.
 *
 * <p>The same jar is both roles. Which one it plays is decided by whether
 * {@code logdemo.upstream} is set, so there is one image to build and load
 * rather than two that can drift. With no upstream configured these endpoints
 * answer 503, which is what a gateway with nowhere to go should say.
 *
 * <p>Upstream status codes are passed through rather than translated. The load
 * mix depends on 404s and 500s reaching the access log as 404s and 500s, and a
 * proxy that turned every failure into a 502 would flatten exactly the
 * distribution the routing rules exist to sort.
 */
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

    /** Everything under /gw goes upstream with the rest of the path attached. */
    @GetMapping("/gw/**")
    public ResponseEntity<String> forward(HttpServletRequest request) {
        if (upstream.isBlank()) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body("no upstream configured\n");
        }
        String tail = request.getRequestURI().substring("/gw".length());
        return call(tail.isEmpty() ? "/" : tail);
    }

    /**
     * Two upstream calls for one inbound request, for when the point is the
     * volume of sidecar traffic rather than its shape.
     */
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
                    // Every status is ours to pass on, so none of them is an
                    // exception here. Without this the client throws on 4xx and
                    // 5xx and the gateway answers 500 to everything that was
                    // not a 200, which is not what the upstream said.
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
            // A real failure to reach the upstream, as opposed to the upstream
            // saying no. Logged with the stack trace on purpose: a multi-line
            // event from a real framework is one of the things this cluster
            // exists to produce.
            log.error("cannot reach upstream {}", url, e);
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body("bad gateway\n");
        }
    }
}
