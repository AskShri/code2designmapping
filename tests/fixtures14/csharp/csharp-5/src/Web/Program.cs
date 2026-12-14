using Microsoft.EntityFrameworkCore;
using MediatR;
using Web;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDb>(o => o.UseSqlite("Data Source=app.db"));
builder.Services.AddMediatR(cfg =>
{
    cfg.RegisterServicesFromAssembly(typeof(Program).Assembly);
    cfg.AddOpenBehavior(typeof(AuditBehavior<,>));
});
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
