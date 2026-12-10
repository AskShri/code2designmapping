package com.acme.docs.web;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController
@RequestMapping("/api/documents")
public class DocumentController {

    private final DocumentService documentService;

    public DocumentController(DocumentService documentService) {
        this.documentService = documentService;
    }

    @PreAuthorize("isAuthenticated()")
    @GetMapping
    public List<Document> list() {
        return documentService.findAll();
    }

    @PreAuthorize("hasRole(T(com.acme.docs.security.Roles).ADMIN)")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {
        documentService.delete(id);
    }
}
