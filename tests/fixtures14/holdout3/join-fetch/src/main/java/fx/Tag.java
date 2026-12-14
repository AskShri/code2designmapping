package fx;

import jakarta.persistence.*;

@Entity
@Table(name = "tag")
public class Tag {
    @Id
    private Long id;
    private String name;
    public Long getId() { return id; }
}
