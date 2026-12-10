using Microsoft.EntityFrameworkCore;
using Shop.Models;
namespace Shop.Data;
public class AppDb : DbContext
{
    public DbSet<Order> Orders { get; set; }
    public DbSet<OrderItem> OrderItems { get; set; }
    public DbSet<Customer> Customers { get; set; }
    public DbSet<Product> Products { get; set; }
}
