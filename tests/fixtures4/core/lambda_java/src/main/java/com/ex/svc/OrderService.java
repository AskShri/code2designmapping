package com.ex.svc;

import com.ex.repo.OrderRepository;
import org.springframework.stereotype.Service;

@Service
public class OrderService {
    private final OrderRepository repo;

    public OrderService(OrderRepository repo) {
        this.repo = repo;
    }

    public Object load(Long id) {
        return repo.findById(id);
    }
}
