package com.ex.shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

// The filter chain requires a login for /api/**; method-level permitAll() only lifts the class-level hasRole.
@RestController
@RequestMapping("/api/reports")
@PreAuthorize("hasRole('ADMIN')")
public class ReportController {
    @GetMapping("/all")
    public Map<String, Object> all() { return Map.of("n", 1); }

    @GetMapping("/mine")
    @PreAuthorize("permitAll()")
    public Map<String, Object> mine() { return Map.of("n", 1); }
}
