package com.ex.web;

import com.ex.api.OrderApi;
import com.ex.model.Order;
import com.ex.repo.OrderRepository;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@PreAuthorize("hasRole('USER')")
public class OrderController implements OrderApi {
    private final OrderRepository orders;

    public OrderController(OrderRepository orders) { this.orders = orders; }

    @Override
    public Order get(Long id) {
        return orders.findById(id).orElseThrow();
    }

    @Override
    public Order create(Order o) {
        return orders.save(o);
    }
}
