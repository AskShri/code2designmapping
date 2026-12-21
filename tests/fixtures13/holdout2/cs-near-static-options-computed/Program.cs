var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var opts = new StaticFileOptions { RequestPath = builder.Configuration["StaticPath"] };
app.UseStaticFiles(opts);
app.MapGet("/api/hello", () => "hi");
app.Run();
