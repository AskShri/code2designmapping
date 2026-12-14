package com.example.demo;
import jakarta.persistence.*;
import java.util.List;
@Entity @Table(name = "owners")
public class Owner {
    @Id private Integer id;
    @OneToMany(mappedBy = "owner", fetch = FetchType.LAZY)
    private List<Pet> pets;
    public List<Pet> getPets() { return pets; }
}
