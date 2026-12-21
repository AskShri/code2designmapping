package com.ex.api;

import com.ex.model.Order;
import org.springframework.web.bind.annotation.*;

@RequestMapping("/api/orders")
public interface OrderApi {
    @GetMapping("/{id}")
    Order get(@PathVariable("id") Long id);

    @PostMapping
    Order create(@RequestBody Order o);
}
