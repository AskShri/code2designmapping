using Microsoft.EntityFrameworkCore;
namespace Web;
public class Order
{
    public int Id { get; set; }
    public bool Active { get; set; }
    public string Name { get; set; }
    public List<OrderLine> Lines { get; set; }
}
public class OrderLine
{
    public int Id { get; set; }
    public int OrderId { get; set; }
}
public class OrderDto
{
    public int Id { get; set; }
    public string Name { get; set; }
}
public class ShopContext : DbContext
{
    public ShopContext(DbContextOptions<ShopContext> options) : base(options) { }
    public DbSet<Order> Orders { get; set; }
    public DbSet<OrderLine> OrderLines { get; set; }
}
public static class OrderQueries
{
    public static IQueryable<Order> WithLines(this IQueryable<Order> q) => q.Include(o => o.Lines);
}
