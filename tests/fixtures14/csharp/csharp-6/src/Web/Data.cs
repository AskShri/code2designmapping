using Microsoft.EntityFrameworkCore;
namespace Web;
public class Product { public int Id { get; set; } public string Name { get; set; } }
public class AuditEntry { public int Id { get; set; } public string What { get; set; } }
public class AppDb : DbContext
{
    public AppDb(DbContextOptions<AppDb> options) : base(options) { }
    public DbSet<Product> Products { get; set; }
    public DbSet<AuditEntry> AuditEntries { get; set; }
}
