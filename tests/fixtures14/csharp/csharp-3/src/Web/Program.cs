var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseStaticFiles("/assets");
app.MapGet("/api/orders", () => Results.Ok());
app.MapFallbackToFile("index.html", new StaticFileOptions
{
    OnPrepareResponse = ctx => ctx.Context.Response.Headers.Append("Cache-Control", "no-store")
});
app.Run();
