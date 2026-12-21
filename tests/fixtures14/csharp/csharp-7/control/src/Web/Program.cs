using Microsoft.EntityFrameworkCore;
using Web;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<BlogContext>(o => o.UseSqlite("Data Source=app.db"));
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
