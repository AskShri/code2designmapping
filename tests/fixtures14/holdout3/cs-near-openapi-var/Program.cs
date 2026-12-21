var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHealthChecks();
builder.Services.AddOpenApi();
var app = builder.Build();
var healthPath = builder.Configuration["Health:Path"];
app.MapHealthChecks(healthPath);
var docPath = builder.Configuration["OpenApi:Path"];
app.MapOpenApi(docPath);
var scalarPrefix = builder.Configuration["Scalar:Prefix"];
app.MapScalarApiReference(scalarPrefix);
app.MapHealthChecks(Paths.Ready);
app.Run();
public static class Paths { public static readonly string Ready = "/readyz"; }
