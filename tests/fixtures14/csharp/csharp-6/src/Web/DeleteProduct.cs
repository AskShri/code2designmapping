using MediatR;
namespace Web;
public record DeleteProduct(int Id) : IRequest<int>;
public class DeleteProductHandler : IRequestHandler<DeleteProduct, int>
{
    private readonly AppDb _db;
    public DeleteProductHandler(AppDb db) { _db = db; }
    public async Task<int> Handle(DeleteProduct request, CancellationToken ct)
    {
        var p = await _db.Products.FindAsync(request.Id);
        _db.Products.Remove(p);
        return await _db.SaveChangesAsync(ct);
    }
}
