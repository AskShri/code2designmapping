using MediatR;
using MediatR.Pipeline;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddMediatR(cfg =>
{
    cfg.RegisterServicesFromAssembly(typeof(Program).Assembly);
    cfg.AddOpenRequestPreProcessor(typeof(AuditPreProcessor<>));
});
var app = builder.Build();

app.MapGet("/api/greetings", async (ISender sender) => await sender.Send(new Ping()));

app.Run();

public record Ping : IRequest<string>;

public class PingHandler : IRequestHandler<Ping, string>
{
    public Task<string> Handle(Ping request, CancellationToken cancellationToken) => Task.FromResult("Pong");
}

public class AuditPreProcessor<TRequest> : IRequestPreProcessor<TRequest> where TRequest : notnull
{
    private readonly AppDbContext _db;
    public AuditPreProcessor(AppDbContext db) { _db = db; }

    public async Task Process(TRequest request, CancellationToken cancellationToken)
    {
        _db.AuditEntries.Add(new AuditEntry { Name = typeof(TRequest).Name });
        await _db.SaveChangesAsync(cancellationToken);
    }
}

public class AuditEntry { public int Id { get; set; } public string? Name { get; set; } }

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AuditEntry> AuditEntries => Set<AuditEntry>();
}
