using FastEndpoints;
using FastEndpoints.Swagger;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddFastEndpoints().SwaggerDocument();
var app = builder.Build();
app.UseFastEndpoints();
if (app.Environment.IsDevelopment())
{
  app.UseSwaggerGen(options => { options.Path = "/openapi/{documentName}.json"; },
                    settings => { settings.Path = "/docs"; settings.DocumentPath = "/openapi/{documentName}.json"; });
}
app.Run();
