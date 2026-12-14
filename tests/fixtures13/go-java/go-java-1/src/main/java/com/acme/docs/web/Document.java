package com.acme.docs.web;

import jakarta.persistence.*;

@Entity
@Table(name = "documents")
public class Document {
    @Id @GeneratedValue private Long id;
    private String owner;
    public Long getId() { return id; }
    public String getOwner() { return owner; }
}
