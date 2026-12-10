var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var opts = new StaticFileOptions { RequestPath = "/static" };
app.UseStaticFiles(opts);
app.MapGet("/api/hello", () => "hi");
app.Run();
