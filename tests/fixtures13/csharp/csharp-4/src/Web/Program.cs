using Microsoft.EntityFrameworkCore;
using Web.Data;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<CatalogContext>(o => o.UseSqlServer(builder.Configuration.GetConnectionString("Catalog")));
builder.Services.AddScoped(typeof(IRepository<>), typeof(EfRepository<>));
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
