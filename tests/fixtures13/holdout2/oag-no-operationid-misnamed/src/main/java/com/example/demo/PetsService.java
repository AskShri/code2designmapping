package com.example.demo;

import com.example.demo.api.PetsApiDelegate;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import java.util.List;

@Service
public class PetsService implements PetsApiDelegate {
    private final PetRepository petRepository;
    public PetsService(PetRepository petRepository) { this.petRepository = petRepository; }

    @Override
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<String>> getPets() {
        return ResponseEntity.ok(petRepository.findAll().stream().map(Pet::getName).toList());
    }

    @Override
    public ResponseEntity<Void> create_pet() {
        petRepository.save(new Pet());
        return ResponseEntity.ok().build();
    }
}
