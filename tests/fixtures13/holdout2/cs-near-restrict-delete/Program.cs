using Microsoft.EntityFrameworkCore;

// A required foreign key whose delete behaviour is configured as Restrict: no cascade.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
var app = builder.Build();

app.MapDelete("/api/lists/{id}", async (int id, AppDbContext db) =>
{
    var list = await db.TodoLists.FindAsync(id);
    if (list is null) return Results.NotFound();
    db.TodoLists.Remove(list);
    await db.SaveChangesAsync();
    return Results.NoContent();
});

app.Run();

public class TodoList { public int Id { get; set; } public string? Title { get; set; } public IList<TodoItem> Items { get; private set; } = new List<TodoItem>(); }
public class TodoItem { public int Id { get; set; } public int ListId { get; set; } public TodoList List { get; set; } = null!; public string? Title { get; set; } }

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<TodoList> TodoLists => Set<TodoList>();
    public DbSet<TodoItem> TodoItems => Set<TodoItem>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        builder.Entity<TodoItem>()
            .HasOne(i => i.List)
            .WithMany(l => l.Items)
            .HasForeignKey(i => i.ListId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}
