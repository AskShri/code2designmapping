var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var thisProduct = builder.Configuration["Product"];
if (thisProduct != null)
{
    app.UseSwagger();
    app.UseSwaggerUI();
}
app.MapGet("/api/orders", () => Results.Ok());
app.Run();
