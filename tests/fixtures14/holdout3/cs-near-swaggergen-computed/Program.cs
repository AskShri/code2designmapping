using FastEndpoints;
using FastEndpoints.Swagger;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddFastEndpoints().SwaggerDocument();
var app = builder.Build();
var docsPath = builder.Configuration["DocsPath"]!;
app.UseFastEndpoints();
// both paths computed at run time: unknown, nothing is emitted for them
app.UseSwaggerGen(o => { o.Path = docsPath + "/{documentName}.json"; }, s => { s.Path = docsPath; });
// Swashbuckle's UseSwaggerUI is not NSwag's UseSwaggerUi
app.UseSwaggerUI();
app.Run();
