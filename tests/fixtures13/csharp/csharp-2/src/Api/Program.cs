using Api;
using Microsoft.AspNetCore.Authorization;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(options =>
{
    options.Conventions.Add(new RoutePrefixConvention(builder.Configuration.GetValue<string>("RoutePrefix")));
});
builder.Services.AddRazorPages();
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok("healthy"));
app.MapPost("/webhooks/stripe", (HttpRequest req) => Results.Ok());
app.MapControllers();
app.MapRazorPages();
app.Run();
