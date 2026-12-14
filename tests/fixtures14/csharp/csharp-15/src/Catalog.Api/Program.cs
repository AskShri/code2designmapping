using Catalog.Api;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(options => { options.Conventions.Add(new RoutePrefixConvention("catalog-api")); });
var app = builder.Build();
app.MapControllers();
app.Run();
