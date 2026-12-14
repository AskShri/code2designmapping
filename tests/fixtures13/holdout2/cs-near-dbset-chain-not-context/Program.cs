using Microsoft.EntityFrameworkCore;

// `page.Todos` is an in-memory list on a plain class that happens to share the DbSet's name:
// a chain broken after it is no database access.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
var app = builder.Build();

app.MapPost("/api/sort", TodoEndpoints.Sort);

app.Run();

public static class TodoEndpoints
{
    public static IResult Sort(TodoPage page)
    {
        var sorted = page
            .Todos
            // by title
            .OrderBy(t => t.Title)
            .ToList();
        return TypedResults.Ok(sorted);
    }
}

public class TodoPage { public List<Todo> Todos { get; set; } = new(); }
public class Todo { public int Id { get; set; } public string? Title { get; set; } }

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Todo> Todos => Set<Todo>();
}
