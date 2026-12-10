// UseStaticFiles() with no wwwroot folder, no RequestPath and no file provider serves nothing.
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.UseStaticFiles();

app.MapGet("/api/hello", () => "Hello");

app.Run();
