package com.ex.repo;

import com.ex.model.Order;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface OrderRepository extends JpaRepository<Order, Long> {
    @Query("SELECT o FROM Order o WHERE o.customerEmail = ?1")
    java.util.List<Order> byEmail(String email);

    @Modifying
    @Query("UPDATE Order o SET o.amount = 0 WHERE o.id = ?1")
    int findAndReset(Long id);
}
