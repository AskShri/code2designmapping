using FastEndpoints;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddFastEndpoints();
var app = builder.Build();
app.UseFastEndpoints(c =>
{
    c.Endpoints.RoutePrefix = "api";
    c.Endpoints.Configurator = ep =>
    {
        if (ep.Routes.Any(r => r.StartsWith("/pi")))
            ep.AllowAnonymous();
    };
});
app.Run();
