package com.example.demo;

import com.example.demo.api.PetsApi;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api")
public class PetController implements PetsApi {

    private final PetRepository petRepository;

    public PetController(PetRepository petRepository) {
        this.petRepository = petRepository;
    }

    @Override
    public ResponseEntity<List<String>> listPets() {
        return ResponseEntity.ok(petRepository.findAll().stream().map(Pet::getName).toList());
    }

    @Override
    public ResponseEntity<String> getPet(Integer petId) {
        return ResponseEntity.of(petRepository.findById(petId).map(Pet::getName));
    }
}
