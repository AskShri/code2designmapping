using MediatR;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
namespace Fix;
public abstract class BaseEvent : INotification { }
public abstract class BaseEntity
{
    private readonly List<BaseEvent> _domainEvents = new();
    public IReadOnlyCollection<BaseEvent> DomainEvents => _domainEvents.AsReadOnly();
    public void AddDomainEvent(BaseEvent domainEvent)
    {
        _domainEvents.Add(domainEvent);
    }
    public void ClearDomainEvents() { _domainEvents.Clear(); }
}
public class TodoItem : BaseEntity { public int Id { get; set; } public string Title { get; set; } = ""; public void Raise() { AddDomainEvent(new TodoItemCreatedEvent(this)); } }
public class Log { public int Id { get; set; } }
public class TodoItemCreatedEvent(TodoItem item) : BaseEvent { public TodoItem Item { get; } = item; }
public class AppDbContext(DbContextOptions<AppDbContext> o) : DbContext(o)
{
    public DbSet<TodoItem> TodoItems => Set<TodoItem>();
    public DbSet<Log> Logs => Set<Log>();
}
public class DispatchDomainEventsInterceptor(IMediator mediator) : SaveChangesInterceptor
{
    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result, CancellationToken ct = default)
    {
        var context = eventData.Context!;
        var entities = context.ChangeTracker.Entries<BaseEntity>().Where(e => e.Entity.DomainEvents.Any()).Select(e => e.Entity);
        var domainEvents = entities.SelectMany(e => e.DomainEvents).ToList();
        entities.ToList().ForEach(e => e.ClearDomainEvents());
        foreach (var domainEvent in domainEvents) await mediator.Publish(domainEvent);
        return await base.SavingChangesAsync(eventData, result, ct);
    }
}
public class TodoItemCreatedHandler(AppDbContext db) : INotificationHandler<TodoItemCreatedEvent>
{
    public async Task Handle(TodoItemCreatedEvent n, CancellationToken ct)
    {
        db.Logs.Add(new Log());
        await db.SaveChangesAsync(ct);
    }
}
[ApiController]
[Route("todos")]
public class TodosController(AppDbContext db) : ControllerBase
{
    [HttpPost]
    public async Task<int> Create(string title)
    {
        var entity = new TodoItem { Title = title };
        entity.Raise();
        db.TodoItems.Add(entity);
        await db.SaveChangesAsync();
        return entity.Id;
    }
}
