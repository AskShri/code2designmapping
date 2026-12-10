using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
var app = builder.Build();

app.MapGet("/api/todos", TodoEndpoints.GetAll);
app.MapPut("/api/todos/{id}", TodoEndpoints.Update);

app.Run();

public static class TodoEndpoints
{
    public static async Task<IResult> GetAll(AppDbContext db)
    {
        var todos = await db.Todos
            .AsNoTracking()
            .OrderBy(t => t.Title)
            .ToListAsync();
        return TypedResults.Ok(todos);
    }

    public static async Task<IResult> Update(int id, Todo input, AppDbContext db)
    {
        var todo = await db
            .Todos
            // by primary key
            .FindAsync([id]);
        if (todo is null) return TypedResults.NotFound();
        todo.Title = input.Title;
        await db.SaveChangesAsync();
        return TypedResults.NoContent();
    }
}

public class Todo { public int Id { get; set; } public string? Title { get; set; } }

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Todo> Todos => Set<Todo>();
}
