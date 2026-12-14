package com.example.demo;

import jakarta.persistence.*;
import java.util.Set;

@Entity
@Table(name = "pets")
public class Pet {
    @Id @GeneratedValue
    private Integer id;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = "pet", fetch = FetchType.EAGER)
    private Set<Visit> visits;
}
