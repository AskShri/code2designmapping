using MediatR;
namespace Ordering.Api;
public class OutboxMessage { public int Id { get; set; } public string Type { get; set; } }
public class OutboxBehavior<TRequest, TResponse> : IPipelineBehavior<TRequest, TResponse> where TRequest : notnull
{
    private readonly OrderingDb _db;
    public OutboxBehavior(OrderingDb db) { _db = db; }
    public async Task<TResponse> Handle(TRequest request, RequestHandlerDelegate<TResponse> next, CancellationToken ct)
    {
        var response = await next();
        _db.OutboxMessages.Add(new OutboxMessage { Type = typeof(TRequest).Name });
        await _db.SaveChangesAsync(ct);
        return response;
    }
}
