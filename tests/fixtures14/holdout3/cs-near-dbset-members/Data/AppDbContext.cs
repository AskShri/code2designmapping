using Microsoft.EntityFrameworkCore;
namespace Fix.Data;
public class Widget { public int Id { get; set; } }
public class Order { public int Id { get; set; } }
public class Tenant { public int Id { get; set; } }
// members of a generic context: a field and an expression-bodied property of concrete entity types are tables;
// the set of the type parameter is not
public class AppDbContext<TKey>(DbContextOptions options) : DbContext(options)
{
  public DbSet<Widget> Widgets = null!;
  public DbSet<Order> Orders => Set<Order>();
  public DbSet<Tenant> Tenants { get; set; }
  public DbSet<TKey> Keys { get; set; }
}
public class AppDbContext(DbContextOptions<AppDbContext> options) : AppDbContext<int>(options);
