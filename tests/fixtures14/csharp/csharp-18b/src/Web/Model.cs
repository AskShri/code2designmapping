using Ardalis.Specification;
using Microsoft.EntityFrameworkCore;
namespace Web;
public class Customer { public int Id { get; set; } public string Name { get; set; } public List<Basket> Baskets { get; set; } }
public class Basket
{
    public int Id { get; set; }
    public int? CustomerId { get; set; }
    public Customer Customer { get; set; }
    public List<BasketItem> Items { get; set; }
}
public class BasketItem { public int Id { get; set; } public int BasketId { get; set; } public int ProductId { get; set; } public Product Product { get; set; } }
public class Product { public int Id { get; set; } public string Name { get; set; } }
public class BasketSummary { public int Id { get; set; } }
public class ShopContext : DbContext
{
    public ShopContext(DbContextOptions<ShopContext> options) : base(options) { }
    public DbSet<Customer> Customers { get; set; }
    public DbSet<Basket> Baskets { get; set; }
    public DbSet<BasketItem> BasketItems { get; set; }
    public DbSet<Product> Products { get; set; }
}
public class BasketWithItemsSpec : Specification<Basket, BasketSummary>
{
    public BasketWithItemsSpec(int id)
    {
        Query.Select(b => new BasketSummary { Id = b.Id });
        Query.Where(b => b.Id == id)
             .Include(b => b.Items)
             .ThenInclude(i => i.Product);
    }
}
public class BasketsOfCustomersWithBasketsSpec : Specification<Basket>
{
    public BasketsOfCustomersWithBasketsSpec(string name)
    {
        Query.Where(b => b.Customer.Baskets.Count > 1).Include(b => b.Customer);
    }
}
public static class BasketQueries
{
    public static IQueryable<Basket> WithItems(this IQueryable<Basket> q) => q.Include(b => b.Items);
}
