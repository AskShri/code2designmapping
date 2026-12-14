var builder = WebApplication.CreateBuilder(args);
builder.Services.AddOpenApiDocument();
var app = builder.Build();
app.UseOpenApi();
app.UseReDoc();
app.Run();
