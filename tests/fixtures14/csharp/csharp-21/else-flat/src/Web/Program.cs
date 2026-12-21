var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}
else
{
    app.UseStaticFiles();
    app.MapFallbackToFile("index.html");
}
app.MapGet("/api/orders", () => Results.Ok());
app.Run();
