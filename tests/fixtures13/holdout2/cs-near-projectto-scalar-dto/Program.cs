using AutoMapper;
using AutoMapper.QueryableExtensions;
using Microsoft.EntityFrameworkCore;

// The DTOs carry only scalar members: TodoListSummaryDto has no Items, and TodoItemDto.ListId maps
// from the item's own ListId column (an exact member wins over flattening List.Id).
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddAutoMapper(cfg => { }, typeof(Program).Assembly);
var app = builder.Build();

app.MapGet("/api/lists", async (AppDbContext db, IMapper mapper) =>
    await db.TodoLists.AsNoTracking().ProjectTo<TodoListSummaryDto>(mapper.ConfigurationProvider).ToListAsync());
app.MapGet("/api/items", async (AppDbContext db, IMapper mapper) =>
    await db.TodoItems.AsNoTracking().ProjectTo<TodoItemDto>(mapper.ConfigurationProvider).ToListAsync());

app.Run();

public class TodoList { public int Id { get; set; } public string? Title { get; set; } public IList<TodoItem> Items { get; set; } = new List<TodoItem>(); }
public class TodoItem { public int Id { get; set; } public int ListId { get; set; } public TodoList List { get; set; } = null!; public string? Title { get; set; } }

public class TodoListSummaryDto { public int Id { get; set; } public string? Title { get; set; } }
public class TodoItemDto { public int Id { get; set; } public int ListId { get; set; } public string? Title { get; set; } }

public class MappingProfile : Profile
{
    public MappingProfile()
    {
        CreateMap<TodoList, TodoListSummaryDto>();
        CreateMap<TodoItem, TodoItemDto>();
    }
}

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<TodoList> TodoLists => Set<TodoList>();
    public DbSet<TodoItem> TodoItems => Set<TodoItem>();
}
