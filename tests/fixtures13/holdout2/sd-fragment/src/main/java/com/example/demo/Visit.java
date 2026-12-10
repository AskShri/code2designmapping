package com.example.demo;

import jakarta.persistence.*;

@Entity
@Table(name = "visits")
public class Visit {
    @Id @GeneratedValue
    private Integer id;

    @ManyToOne
    @JoinColumn(name = "pet_id")
    private Pet pet;
}
