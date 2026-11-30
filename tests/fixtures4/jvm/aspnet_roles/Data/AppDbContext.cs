using Microsoft.EntityFrameworkCore;

namespace Shop.Data;

public class Customer
{
    public int Id { get; set; }
    public string Email { get; set; }
    public string FullName { get; set; }
}

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }
    public DbSet<Customer> Customers { get; set; }
}
