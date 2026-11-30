using Microsoft.EntityFrameworkCore;

namespace Shop.Data;

public class ShopDb : DbContext
{
    public ShopDb(DbContextOptions<ShopDb> options) : base(options) { }
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Customer> Customers { get; set; } = null!;
}

public class Order
{
    public int Id { get; set; }
    public decimal Amount { get; set; }
}

public class Customer
{
    public int Id { get; set; }
    public string Email { get; set; } = "";
}
