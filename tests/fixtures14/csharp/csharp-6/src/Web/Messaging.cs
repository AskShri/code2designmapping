using MediatR;
using Microsoft.EntityFrameworkCore;
namespace Web;
public interface ICommand<TResponse> : IRequest<TResponse> { }

public record GetProducts : IRequest<List<Product>>;
public record RenameProduct(int Id, string Name) : ICommand<int>;

public class GetProductsHandler : IRequestHandler<GetProducts, List<Product>>
{
    private readonly AppDb _db;
    public GetProductsHandler(AppDb db) { _db = db; }
    public Task<List<Product>> Handle(GetProducts request, CancellationToken ct) => _db.Products.ToListAsync(ct);
}

public class RenameProductHandler : IRequestHandler<RenameProduct, int>
{
    private readonly AppDb _db;
    public RenameProductHandler(AppDb db) { _db = db; }
    public async Task<int> Handle(RenameProduct request, CancellationToken ct)
    {
        var p = await _db.Products.FindAsync(request.Id);
        p.Name = request.Name;
        _db.Products.Update(p);
        return await _db.SaveChangesAsync(ct);
    }
}

// runs for commands only: the generic constraint keeps it off queries
public class AuditBehavior<TRequest, TResponse> : IPipelineBehavior<TRequest, TResponse>
    where TRequest : ICommand<TResponse>
{
    private readonly AppDb _db;
    public AuditBehavior(AppDb db) { _db = db; }
    public async Task<TResponse> Handle(TRequest request, RequestHandlerDelegate<TResponse> next, CancellationToken ct)
    {
        var response = await next();
        _db.AuditEntries.Add(new AuditEntry { What = typeof(TRequest).Name });
        await _db.SaveChangesAsync(ct);
        return response;
    }
}
