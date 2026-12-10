package com.acme.shop.web;

import com.acme.shop.client.InventoryClient;
import com.acme.shop.domain.*;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private final OrderRepository orders;
    private final InventoryClient inventory;

    public OrderController(OrderRepository orders, InventoryClient inventory) {
        this.orders = orders;
        this.inventory = inventory;
    }

    @GetMapping("/{id}/stock")
    public int stock(@PathVariable Long id) {
        return inventory.stock("x");
    }

    @PostMapping("/quote")
    public int quote(@RequestBody Order order) {
        return order.getItems().size() * 5;
    }

    @PostMapping
    public Order create(@RequestBody Order order) {
        Order fresh = new Order();
        fresh.getItems().addAll(order.getItems());
        return orders.save(fresh);
    }
}
