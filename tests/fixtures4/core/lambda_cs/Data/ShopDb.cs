using Microsoft.EntityFrameworkCore;

namespace Shop.Data;

public class ShopContext : DbContext
{
    public ShopContext(DbContextOptions<ShopContext> options) : base(options) { }
    public DbSet<Customer> Customers { get; set; } = null!;
}

public class Customer
{
    public int Id { get; set; }
    public string Email { get; set; } = "";
}
