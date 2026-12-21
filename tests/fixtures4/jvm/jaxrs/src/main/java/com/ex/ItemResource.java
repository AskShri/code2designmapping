package com.ex;

import jakarta.annotation.security.RolesAllowed;
import jakarta.annotation.security.PermitAll;
import jakarta.ws.rs.*;
import jakarta.persistence.EntityManager;
import jakarta.inject.Inject;

@Path("/items")
public class ItemResource {
    @Inject
    EntityManager em;

    @GET
    @PermitAll
    public java.util.List<Item> list() {
        return em.createQuery("SELECT i FROM Item i", Item.class).getResultList();
    }

    @GET
    @Path("/{id}")
    public Item get(@PathParam("id") Long id) {
        return em.find(Item.class, id);
    }

    @POST
    @RolesAllowed("admin")
    public void create(Item i) {
        em.persist(i);
    }

    @DELETE
    @Path("{id}")
    @RolesAllowed("admin")
    public void delete(@PathParam("id") Long id) {
        em.remove(em.find(Item.class, id));
    }
}
