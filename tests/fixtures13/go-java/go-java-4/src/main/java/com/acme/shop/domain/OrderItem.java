package com.acme.shop.domain;

import jakarta.persistence.*;

@Entity
@Table(name = "order_items")
public class OrderItem {
    @Id @GeneratedValue private Long id;
    @ManyToOne private Order order;
}
