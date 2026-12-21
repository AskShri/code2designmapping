using MediatR;
using Microsoft.EntityFrameworkCore;
namespace Catalog.Api;
public class CatalogItem { public int Id { get; set; } }
public class CatalogDb : DbContext
{
    public CatalogDb(DbContextOptions<CatalogDb> options) : base(options) { }
    public DbSet<CatalogItem> CatalogItems { get; set; }

}
public record GetCatalogItems : IRequest<List<CatalogItem>>;
public class GetCatalogItemsHandler : IRequestHandler<GetCatalogItems, List<CatalogItem>>
{
    private readonly CatalogDb _db;
    public GetCatalogItemsHandler(CatalogDb db) { _db = db; }
    public Task<List<CatalogItem>> Handle(GetCatalogItems request, CancellationToken ct) => _db.CatalogItems.ToListAsync(ct);
}
