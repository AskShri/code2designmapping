package com.example.demo;
import com.example.demo.api.PetsApi;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController

public class PetController implements PetsApi {
    private final PetRepository repo;
    public PetController(PetRepository repo) { this.repo = repo; }

    @Override
    public ResponseEntity<List<String>> listPets() {
        return ResponseEntity.ok(repo.findAll().stream().map(Pet::getName).toList());
    }


    @Override
    public ResponseEntity<Void> addPets() {
        repo.save(new Pet());
        return ResponseEntity.ok().build();
    }
}
