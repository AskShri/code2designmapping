package com.example.demo;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class PetDao {

    @PersistenceContext
    private EntityManager em;

    @Transactional
    public void delete(Integer id) {
        Pet pet = em.find(Pet.class, id);
        em.remove(em.contains(pet) ? pet : em.merge(pet));
        em.createNativeQuery("DELETE FROM pet_tags WHERE pet_id = :id").setParameter("id", id).executeUpdate();
    }
}
