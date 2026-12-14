package com.ex.shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

// class-level permitAll(): every route of this controller is open to anonymous callers
@RestController
@RequestMapping("/api/items")
@PreAuthorize("permitAll()")
public class ItemController {
    @GetMapping("/{itemId}")
    public Map<String, Object> getItem(@PathVariable Long itemId) { return Map.of("id", itemId); }

    @PostMapping
    public Map<String, Object> createItem(@RequestBody Map<String, Object> body) { return body; }
}
