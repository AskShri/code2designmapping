using Microsoft.EntityFrameworkCore;
using Fix;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlServer("x"));
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
