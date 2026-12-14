using Api;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(options =>
{
    options.UseCentralRoutePrefix(new RouteAttribute("api/v1"));
});
var app = builder.Build();
app.MapControllers();
app.Run();
