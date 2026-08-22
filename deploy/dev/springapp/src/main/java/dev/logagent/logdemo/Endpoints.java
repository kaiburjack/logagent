package dev.logagent.logdemo;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Three endpoints that answer with three different status codes, so that the
 * sidecar's access log has something to route on. Istio writes one JSON line
 * per request with the response_code in it; the interesting half of a
 * production access log is the half that is not a 2xx.
 */
@RestController
public class Endpoints {

    @GetMapping("/ok")
    public ResponseEntity<String> ok() {
        return ResponseEntity.ok("ok\n");
    }

    @GetMapping("/missing")
    public ResponseEntity<String> missing() {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body("not found\n");
    }

    @GetMapping("/boom")
    public ResponseEntity<String> boom() {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("boom\n");
    }
}
