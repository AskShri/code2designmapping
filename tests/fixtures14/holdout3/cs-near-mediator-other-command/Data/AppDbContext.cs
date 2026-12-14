using Microsoft.EntityFrameworkCore;
namespace Fix.Data;
public class Widget { public int Id { get; set; } }
public class AuditEntry { public int Id { get; set; } }
public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
  public DbSet<Widget> Widgets { get; set; }
  public DbSet<AuditEntry> AuditEntries { get; set; }
}
