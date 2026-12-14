package com.example.demo;

import java.util.Collection;

public interface PetRepository {
    Collection<Pet> findAll();
    void delete(Pet pet);
}
