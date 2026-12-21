using Mediator;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
namespace Fix.Data;

public abstract class HasDomainEvents
{
  private readonly List<INotification> _events = new();
  public IReadOnlyCollection<INotification> DomainEvents => _events;
  protected void RegisterDomainEvent(INotification e) => _events.Add(e);
  public void ClearDomainEvents() => _events.Clear();
}

public record WidgetRenamedEvent(int WidgetId) : INotification;

public class Widget : HasDomainEvents
{
  public int Id { get; set; }
  public string Name { get; set; } = "";
  public void Rename(string name) { Name = name; RegisterDomainEvent(new WidgetRenamedEvent(Id)); }
}
public class AuditEntry { public int Id { get; set; } public string Text { get; set; } = ""; }

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
  public DbSet<Widget> Widgets { get; set; }
  public DbSet<AuditEntry> AuditEntries { get; set; }
}

// dispatches the events of every tracked entity after SaveChanges
public class EventDispatchInterceptor(IMediator mediator) : SaveChangesInterceptor
{
  public override async ValueTask<int> SavedChangesAsync(SaveChangesCompletedEventData eventData, int result, CancellationToken ct = default)
  {
    foreach (var entity in eventData.Context!.ChangeTracker.Entries<HasDomainEvents>().Select(e => e.Entity).ToArray())
    {
      foreach (INotification domainEvent in entity.DomainEvents.ToArray())
        await mediator.Publish(domainEvent, ct);
      entity.ClearDomainEvents();
    }
    return result;
  }
}

public class WidgetRenamedHandler(IDbContextFactory<AppDbContext> factory) : INotificationHandler<WidgetRenamedEvent>
{
  public async ValueTask Handle(WidgetRenamedEvent e, CancellationToken ct)
  {
    var db = factory.CreateDbContext();
    db.AuditEntries.Add(new AuditEntry { Text = "renamed" });
    await db.SaveChangesAsync(ct);
  }
}

[ApiController]
[Route("widgets")]
public class WidgetsController(AppDbContext db) : ControllerBase
{
  [HttpPut("{id}")]
  public async Task Rename(int id, string name)
  {
    var w = await db.Widgets.FindAsync(id);
    w!.Rename(name);
    await db.SaveChangesAsync();
  }
}
