using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using AutoMapper;
namespace Web;
public class AppUser : IdentityUser
{
    public string DisplayName { get; set; }
}
public class Product
{
    public int Id { get; set; }
    public string Name { get; set; }
}
public class Order
{
    public int Id { get; set; }
    public string UserId { get; set; }
    public AppUser User { get; set; }
    public int ProductId { get; set; }
    public Product Product { get; set; }
    public List<OrderLine> Lines { get; set; }
}
public class OrderLine
{
    public int Id { get; set; }
    public int OrderId { get; set; }
}
public class Cart
{
    public int Id { get; set; }
    public List<Order> Orders { get; set; } = new();
}
public class OrderDto
{
    public int Id { get; set; }
    public int LinesCount { get; set; }
    public string UserDisplayName { get; set; }
}
public class OrderProfile : Profile
{
    public OrderProfile() { CreateMap<Order, OrderDto>(); }
}
public class ShopContext : IdentityDbContext<AppUser>
{
    public ShopContext(DbContextOptions<ShopContext> options) : base(options) { }
    public DbSet<Order> Orders { get; set; }
    public DbSet<OrderLine> OrderLines { get; set; }
    public DbSet<Product> Products { get; set; }
}
