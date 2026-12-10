using Microsoft.EntityFrameworkCore;
using Shop.Data;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<ShopDb>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Shop")));
builder.Services.AddControllers();

var app = builder.Build();
app.MapControllers();

app.MapPost("/orders", async (Order o, ShopDb db) =>
{
    db.Orders.Add(o);
    await db.SaveChangesAsync();
    return Results.Created($"/orders/{o.Id}", o);
});

app.Run();
