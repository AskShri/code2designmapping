using MediatR;
using Microsoft.EntityFrameworkCore;

// A closed behaviour registered for another request type, an open behaviour that is never registered,
// and a Publish (notifications do not run the request pipeline): none of them runs for Ping.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddMediatR(cfg =>
{
    cfg.RegisterServicesFromAssembly(typeof(Program).Assembly);
    cfg.AddBehavior<IPipelineBehavior<Archive, Unit>, ArchiveAudit>();
});
var app = builder.Build();

app.MapGet("/api/greetings", async (ISender sender) => await sender.Send(new Ping()));
app.MapPost("/api/events", async (IPublisher publisher) => await publisher.Publish(new Pinged()));

app.Run();

public record Ping : IRequest<string>;
public record Archive : IRequest<Unit>;
public record Pinged : INotification;

public class PingHandler : IRequestHandler<Ping, string>
{
    public Task<string> Handle(Ping request, CancellationToken cancellationToken) => Task.FromResult("Pong");
}

public class ArchiveAudit : IPipelineBehavior<Archive, Unit>
{
    private readonly AppDbContext _db;
    public ArchiveAudit(AppDbContext db) { _db = db; }
    public async Task<Unit> Handle(Archive request, RequestHandlerDelegate<Unit> next, CancellationToken ct)
    {
        _db.AuditEntries.Add(new AuditEntry { Name = "archive" });
        await _db.SaveChangesAsync(ct);
        return await next();
    }
}

public class UnregisteredAudit<TRequest, TResponse> : IPipelineBehavior<TRequest, TResponse> where TRequest : notnull
{
    private readonly AppDbContext _db;
    public UnregisteredAudit(AppDbContext db) { _db = db; }
    public async Task<TResponse> Handle(TRequest request, RequestHandlerDelegate<TResponse> next, CancellationToken ct)
    {
        _db.AuditEntries.Add(new AuditEntry { Name = typeof(TRequest).Name });
        await _db.SaveChangesAsync(ct);
        return await next();
    }
}

public class AuditEntry { public int Id { get; set; } public string? Name { get; set; } }

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();
}
