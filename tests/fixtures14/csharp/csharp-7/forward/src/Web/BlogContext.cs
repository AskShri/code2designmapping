using Microsoft.EntityFrameworkCore;
namespace Web;
public class BlogContext : DbContext
{
    public BlogContext(DbContextOptions<BlogContext> options) : base(options) { }
    public DbSet<Author> Authors { get; set; }
    public DbSet<Article> Articles { get; set; }
    public DbSet<Comment> Comments { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // deleting an author keeps the comments
        modelBuilder.Entity<Comment>()
            .HasOne(c => c.Author)
            .WithMany(a => a.Comments)
            .OnDelete(DeleteBehavior.SetNull);
    }
}
