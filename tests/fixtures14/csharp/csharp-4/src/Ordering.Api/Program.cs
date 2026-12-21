using Microsoft.EntityFrameworkCore;
using MediatR;
using Ordering.Api;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<OrderingDb>(o => o.UseSqlite("Data Source=Ordering.db"));
builder.Services.AddMediatR(cfg =>
{
    cfg.RegisterServicesFromAssembly(typeof(Program).Assembly);
    cfg.AddOpenBehavior(typeof(OutboxBehavior<,>));
});
var app = builder.Build();
app.MapGet("/ordering/items", async (ISender sender) => await sender.Send(new GetOrderingItems()));
app.Run();
