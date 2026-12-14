package com.example.demo;
import org.springframework.data.repository.Repository;
public interface SpringDataOwnerStore extends Store<Owner>, Repository<Owner, Integer> {}
