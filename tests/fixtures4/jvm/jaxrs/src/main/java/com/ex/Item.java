package com.ex;

import jakarta.persistence.*;

@Entity
@Table(name = "items")
public class Item {
    @Id
    private Long id;
    private String name;
}
