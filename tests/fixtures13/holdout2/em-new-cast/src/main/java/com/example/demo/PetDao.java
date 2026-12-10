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
        em.persist(new Pet());
        em.merge((Pet) other(id));
        em.createQuery("select distinct p from Pet p").getResultList();
        em.createQuery(
            "delete from Pet p where p.id = :id").setParameter("id", id).executeUpdate();
    }
    private Object other(Integer id) { return null; }
}
