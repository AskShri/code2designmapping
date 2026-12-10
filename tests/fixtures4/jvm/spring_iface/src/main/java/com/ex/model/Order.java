package com.ex.model;

import jakarta.persistence.*;

@Entity
@Table(name = "orders")
public class Order {
    @Id
    private Long id;
    private String customerEmail;
    private long amount;
}
