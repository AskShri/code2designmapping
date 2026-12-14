using Fix;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHealthChecks();
var app = builder.Build();
app.MapDefaultEndpoints();
app.MapHealthChecks("/ready");
app.Run();
