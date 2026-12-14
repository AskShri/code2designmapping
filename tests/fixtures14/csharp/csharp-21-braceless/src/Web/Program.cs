var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
if (app.Environment.IsProduction())
    app.UseExceptionHandler("/Error");
else
    app.UseSwagger();
app.MapGet("/api/orders", () => Results.Ok());
app.Run();
