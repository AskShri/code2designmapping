using Microsoft.EntityFrameworkCore;
using MediatR;
using Catalog.Api;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<CatalogDb>(o => o.UseSqlite("Data Source=Catalog.db"));
builder.Services.AddMediatR(cfg =>
{
    cfg.RegisterServicesFromAssembly(typeof(Program).Assembly);

});
var app = builder.Build();
app.MapGet("/catalog/items", async (ISender sender) => await sender.Send(new GetCatalogItems()));
app.Run();
