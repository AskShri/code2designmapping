using FastEndpoints;
using Microsoft.EntityFrameworkCore;
using Fix.Data;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDbContext>(o => o.UseSqlite("Data Source=app.db"));
builder.Services.AddFastEndpoints();
var app = builder.Build();
app.UseFastEndpoints(c => c.Endpoints.RoutePrefix = "api");
app.Run();
