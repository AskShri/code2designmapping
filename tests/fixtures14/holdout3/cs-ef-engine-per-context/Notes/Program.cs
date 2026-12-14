using Microsoft.EntityFrameworkCore;
using Notes.Data;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<NotesDbContext>(o => o.UseSqlite("Data Source=notes.db"));
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
