using Ordering.Api;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(options => { options.Conventions.Add(new RoutePrefixConvention("ordering-api")); });
var app = builder.Build();
app.MapControllers();
app.Run();
