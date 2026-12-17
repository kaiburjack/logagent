package dev.logagent.logdemo;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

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
