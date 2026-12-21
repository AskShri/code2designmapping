package com.ex.shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

// class-level hasRole; the method-level permitAll() replaces it for /terms (method annotation wins in Spring)
@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {
    @GetMapping("/stats")
    public Map<String, Object> stats() { return Map.of("n", 1); }

    @GetMapping("/terms")
    @PreAuthorize("permitAll()")
    public Map<String, Object> terms() { return Map.of("ok", true); }
}
