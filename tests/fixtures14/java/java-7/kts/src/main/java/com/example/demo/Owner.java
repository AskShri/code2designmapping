package com.example.demo;
import jakarta.persistence.*;
@Entity @Table(name = "owners")
public class Owner { @Id private Integer id; private String name; public String getName() { return name; } }
