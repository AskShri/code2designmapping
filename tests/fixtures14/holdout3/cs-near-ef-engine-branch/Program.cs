using Microsoft.EntityFrameworkCore;
using Shop.Data;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<ShopDbContext>(o =>
{
  if (builder.Configuration.GetValue<bool>("UseSqlServer"))
    o.UseSqlServer(builder.Configuration.GetConnectionString("Shop"));
  else
    o.UseSqlite("Data Source=shop.db");
});
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
