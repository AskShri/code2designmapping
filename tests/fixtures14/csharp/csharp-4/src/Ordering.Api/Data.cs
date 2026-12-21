using MediatR;
using Microsoft.EntityFrameworkCore;
namespace Ordering.Api;
public class OrderingItem { public int Id { get; set; } }
public class OrderingDb : DbContext
{
    public OrderingDb(DbContextOptions<OrderingDb> options) : base(options) { }
    public DbSet<OrderingItem> OrderingItems { get; set; }
    public DbSet<OutboxMessage> OutboxMessages { get; set; }
}
public record GetOrderingItems : IRequest<List<OrderingItem>>;
public class GetOrderingItemsHandler : IRequestHandler<GetOrderingItems, List<OrderingItem>>
{
    private readonly OrderingDb _db;
    public GetOrderingItemsHandler(OrderingDb db) { _db = db; }
    public Task<List<OrderingItem>> Handle(GetOrderingItems request, CancellationToken ct) => _db.OrderingItems.ToListAsync(ct);
}
