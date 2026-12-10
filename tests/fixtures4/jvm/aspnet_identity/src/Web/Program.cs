using Microsoft.EntityFrameworkCore;
using Shop.Infrastructure.Data;
using Shop.Infrastructure.Identity;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<ShopContext>(c => c.UseSqlServer(builder.Configuration.GetConnectionString("ShopConnection")));
builder.Services.AddDbContext<AppIdentityDbContext>(c => c.UseSqlServer(builder.Configuration.GetConnectionString("IdentityConnection")));
builder.Services.AddIdentity<ApplicationUser, IdentityRole>().AddEntityFrameworkStores<AppIdentityDbContext>();
builder.Services.AddMediatR(cfg => cfg.RegisterServicesFromAssembly(typeof(Program).Assembly));
builder.Services.AddRazorPages();
var app = builder.Build();
app.MapControllers();
app.MapRazorPages();
app.Run();
