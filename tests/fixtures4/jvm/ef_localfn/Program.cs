using Microsoft.EntityFrameworkCore;
using Shop.Data;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<ShopDb>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Shop")));
var app = builder.Build();

app.MapGet("/customers", async (ShopDb db) => await db.Customers.ToListAsync());
app.MapPost("/orders", CreateOrder);

app.Run();

static async Task<IResult> CreateOrder(Order o, ShopDb db)
{
    db.Orders.Add(o);
    await db.SaveChangesAsync();
    return Results.Created($"/orders/{o.Id}", o);
}
