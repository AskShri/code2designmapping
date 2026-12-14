using MediatR;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddMediatR(cfg => cfg.RegisterServicesFromAssemblyContaining<Program>());
builder.Services.AddTransient(typeof(IPipelineBehavior<,>), typeof(AuditBehavior<,>));
var app = builder.Build();
app.MapGet("/api/ping", async (ISender sender) => await sender.Send(new Ping()));
app.MapPost("/api/notify", async (IPublisher pub) => await pub.Publish(new Pinged()));
app.Run();

public record Ping : IRequest<string>;
public record Pinged : INotification;
public class PingHandler : IRequestHandler<Ping, string> { public Task<string> Handle(Ping r, CancellationToken ct) => Task.FromResult("x"); }
public class PingedHandler : INotificationHandler<Pinged> { public Task Handle(Pinged n, CancellationToken ct) => Task.CompletedTask; }

public class AuditBehavior<TRequest, TResponse> : IPipelineBehavior<TRequest, TResponse> where TRequest : notnull
{
    private readonly AppDbContext _db;
    public AuditBehavior(AppDbContext db) { _db = db; }
    public async Task<TResponse> Handle(TRequest request, RequestHandlerDelegate<TResponse> next, CancellationToken ct)
    {
        _db.AuditEntries.Add(new AuditEntry());
        await _db.SaveChangesAsync(ct);
        return await next();
    }
}
// never registered: MediatR does not scan behaviours
public class MetricsBehavior<TRequest, TResponse> : IPipelineBehavior<TRequest, TResponse> where TRequest : notnull
{
    private readonly AppDbContext _db;
    public MetricsBehavior(AppDbContext db) { _db = db; }
    public async Task<TResponse> Handle(TRequest request, RequestHandlerDelegate<TResponse> next, CancellationToken ct)
    {
        _db.Metrics.Add(new Metric());
        return await next();
    }
}
public class AuditEntry { public int Id { get; set; } }
public class Metric { public int Id { get; set; } }
public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();
    public DbSet<Metric> Metrics => Set<Metric>();
}
