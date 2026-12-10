using ContosoUniversity.Data;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<SchoolContext>(o => o.UseSqlServer(builder.Configuration.GetConnectionString("SchoolContext")));
builder.Services.AddMediatR(cfg => cfg.RegisterServicesFromAssemblyContaining<Program>());
builder.Services.AddRazorPages();
var app = builder.Build();
app.MapRazorPages();
app.Run();
