using Microsoft.EntityFrameworkCore;
using Shop.Data;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<ShopDbContext>(o => o.UseSqlServer(builder.Configuration.GetConnectionString("Shop")));
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
