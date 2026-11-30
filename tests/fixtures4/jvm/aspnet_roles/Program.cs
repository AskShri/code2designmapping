using Microsoft.EntityFrameworkCore;
using Shop.Data;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Shop")));
builder.Services.AddControllers();
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

var admin = app.MapGroup("/admin").RequireAuthorization("AdminPolicy");
admin.MapDelete("/cache", () => Results.Ok());

app.MapGet("/me", () => "me").RequireAuthorization();

app.Run();
