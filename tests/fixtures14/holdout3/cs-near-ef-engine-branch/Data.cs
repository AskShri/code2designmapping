using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Shop.Data;
public class Product { public int Id { get; set; } }
public class ShopDbContext(DbContextOptions<ShopDbContext> options) : DbContext(options)
{
  public DbSet<Product> Products { get; set; }
}
[ApiController]
[Route("products")]
public class ProductsController(ShopDbContext db) : ControllerBase
{
  [HttpGet]
  public List<Product> List() => db.Products.ToList();
}
