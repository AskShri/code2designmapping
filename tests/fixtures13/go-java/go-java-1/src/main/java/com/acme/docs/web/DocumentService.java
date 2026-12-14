package com.acme.docs.web;

import org.springframework.stereotype.Service;
import java.util.List;

@Service
public class DocumentService {
    private final DocumentRepository repo;
    public DocumentService(DocumentRepository repo) { this.repo = repo; }
    public List<Document> findAll() { return repo.findAll(); }
    public void delete(Long id) { repo.deleteById(id); }
}
