var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHealthChecks();
var app = builder.Build();
string probePath = builder.Configuration["ProbePath"] ?? "/probe";
app.MapHealthChecks(probePath);
app.MapHealthChecks(Paths.Unknown);
app.Run();
