using Microsoft.EntityFrameworkCore;
using Fix.Data;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("Data Source=app.db").AddInterceptors(new EventDispatchInterceptor()));
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
