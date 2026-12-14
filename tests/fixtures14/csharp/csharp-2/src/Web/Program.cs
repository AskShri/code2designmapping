using Microsoft.AspNetCore.Authorization;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", p => p.RequireAuthenticatedUser().RequireRole("admin"));
});

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/api/public", () => Results.Ok());
app.MapDelete("/api/users/{id}", (int id) => Results.Ok()).RequireAuthorization("AdminOnly");
app.Run();
