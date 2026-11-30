using Microsoft.EntityFrameworkCore;
using Shop.ApplicationCore.Entities;

namespace Shop.Infrastructure.Data;

public class ShopContext : DbContext
{
    public ShopContext(DbContextOptions<ShopContext> options) : base(options) { }
    public DbSet<Order> Orders { get; set; }
    public DbSet<Basket> Baskets { get; set; }
}
