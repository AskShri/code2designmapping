package com.example.demo;

import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class PetController {

    private final PetDao petDao;

    public PetController(PetDao petDao) {
        this.petDao = petDao;
    }

    @DeleteMapping("/pets/{id}")
    public void delete(@PathVariable Integer id) {
        petDao.delete(id);
    }
}
