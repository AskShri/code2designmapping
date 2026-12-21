using AutoMapper;
using AutoMapper.QueryableExtensions;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
var app = builder.Build();
app.MapGet("/api/orders", async (AppDbContext db, IMapper mapper) =>
    await db.Orders.Where(o => o.Id > 0).ProjectTo<OrderDto>(mapper.ConfigurationProvider).ToListAsync());
app.MapGet("/api/orders2", async (AppDbContext db, IMapper mapper) =>
    await mapper.ProjectTo<OrderDto>(db.Orders).ToListAsync());
app.MapGet("/api/orders3", async (AppDbContext db, IMapper mapper) =>
    await db.Orders.ProjectTo<OrderSummaryDto>(mapper.ConfigurationProvider).ToListAsync());
app.Run();

public class Customer { public int Id { get; set; } public string Name { get; set; } = ""; }
public class OrderLine { public int Id { get; set; } public int OrderId { get; set; } public Order Order { get; set; } = null!; }
public class Order
{
    public int Id { get; set; }
    public int CustomerId { get; set; }
    public Customer Customer { get; set; } = null!;
    public List<OrderLine> Lines { get; set; } = new();
}
public class OrderDto { public int Id { get; set; } public string CustomerName { get; set; } = ""; }
// Lines is ignored in the map: not part of the projection
public class OrderSummaryDto { public int Id { get; set; } public int CustomerId { get; set; } public List<int> Lines { get; set; } = new(); }
public class Profile1 : Profile
{
    public Profile1()
    {
        CreateMap<Order, OrderDto>();
        CreateMap<Order, OrderSummaryDto>().ForMember(d => d.Lines, o => o.Ignore());
    }
}
public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<OrderLine> OrderLines => Set<OrderLine>();
}
