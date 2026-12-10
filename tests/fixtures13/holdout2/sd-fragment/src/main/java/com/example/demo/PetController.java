package com.example.demo;

import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collection;

@RestController
public class PetController {

    private final PetRepository petRepository;

    public PetController(PetRepository petRepository) {
        this.petRepository = petRepository;
    }

    @GetMapping("/pets")
    public Collection<Pet> list() {
        return petRepository.findAll();
    }

    @DeleteMapping("/pets")
    public void delete(Pet pet) {
        petRepository.delete(pet);
    }
}
