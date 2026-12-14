package com.example.demo;
import com.example.demo.api.OwnersApi;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController

public class OwnerController implements OwnersApi {
    private final OwnerRepository repo;
    public OwnerController(OwnerRepository repo) { this.repo = repo; }

    @Override
    public ResponseEntity<List<String>> listOwners() {
        return ResponseEntity.ok(repo.findAll().stream().map(Owner::getName).toList());
    }


    @Override
    public ResponseEntity<Void> addOwners() {
        repo.save(new Owner());
        return ResponseEntity.ok().build();
    }
}
