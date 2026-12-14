package com.example.demo;
import jakarta.persistence.*;
@Entity @Table(name = "pets")
public class Pet { @Id private Integer id; private String name; public String getName() { return name; } }
