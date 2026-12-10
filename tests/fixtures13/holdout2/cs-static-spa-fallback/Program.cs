var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.UseFileServer();

app.MapGet("/api/hello", () => "Hello");

app.MapFallbackToFile("index.html");

app.Run();
