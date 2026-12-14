package com.ex.web;

import com.ex.repo.OrderRepository;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin")
public class AdminController {
    private final OrderRepository orderRepository;

    public AdminController(OrderRepository orderRepository) { this.orderRepository = orderRepository; }

    @GetMapping("/search")
    public Object search(@RequestParam String email) {
        return orderRepository.byEmail(email);
    }

    @PostMapping("/reset")
    public int reset(@RequestParam Long id) {
        return orderRepository.findAndReset(id);
    }
}
