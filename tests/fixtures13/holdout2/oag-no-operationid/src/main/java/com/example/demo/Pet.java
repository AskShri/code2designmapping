package com.example.demo;

import jakarta.persistence.*;

@Entity
@Table(name = "pets")
public class Pet {
    @Id @GeneratedValue
    private Integer id;
    private String name;
    public Integer getId() { return id; }
    public String getName() { return name; }
}
