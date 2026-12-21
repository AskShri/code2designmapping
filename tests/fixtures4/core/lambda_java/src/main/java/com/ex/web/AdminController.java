package com.ex.web;

import com.ex.repo.OrderRepository;
import com.ex.svc.OrderService;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin")
public class AdminController {
    private final OrderRepository orderRepository;
    private final OrderService orderService;

    public AdminController(OrderRepository orderRepository, OrderService orderService) {
        this.orderRepository = orderRepository;
        this.orderService = orderService;
    }

    // store call on the same line as a lambda; the call runs in the method
    @GetMapping("/same-line")
    public Object sameLine(@RequestParam Long id) {
        return orderRepository.findById(id).map(o -> o.toString()).orElse("none");
    }

    // store call inside a multi-line block lambda
    @GetMapping("/block")
    public Object block(@RequestParam Long id) {
        return java.util.List.of(id).stream().map(i -> {
            return orderRepository.findById(i);
        }).toList();
    }

    // service call made from inside a lambda
    @GetMapping("/via-service")
    public Object viaService(@RequestParam Long id) {
        return java.util.List.of(id).stream()
            .map(i -> orderService.load(i))
            .toList();
    }

    // controls: no lambda
    @GetMapping("/plain")
    public Object plain(@RequestParam Long id) {
        return orderRepository.findById(id);
    }

    @GetMapping("/plain-service")
    public Object plainService(@RequestParam Long id) {
        return orderService.load(id);
    }
}
