package com.example.demo;
import jakarta.persistence.*;
import java.util.List;
public class VisitStatsImpl implements VisitStats {
    @PersistenceContext
    private EntityManager em;
    @Override
    public List<Object[]> computeStats() {
        return em.createNativeQuery("SELECT pet_id, count(*) FROM visits GROUP BY pet_id").getResultList();
    }
}
