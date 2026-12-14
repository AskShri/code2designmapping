package com.example.demo;
import org.springframework.data.repository.Repository;
public interface SpringDataPetStore extends Store<Pet>, Repository<Pet, Integer> {}
