var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHealthChecks();
var app = builder.Build();
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(c => { c.RoutePrefix = "docs"; });
}
else
{
    // production only: the SPA is served by the API host (the dev server serves it in development)
    app.UseStaticFiles();
    app.MapFallbackToFile("index.html");
}
app.MapGet("/api/orders", () => Results.Ok());
app.Run();
