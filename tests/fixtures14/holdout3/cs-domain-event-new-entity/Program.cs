using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Fix;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<ISaveChangesInterceptor, DispatchDomainEventsInterceptor>();
builder.Services.AddDbContext<AppDbContext>((sp, o) =>
{
    o.AddInterceptors(sp.GetServices<ISaveChangesInterceptor>());
    o.UseSqlServer("x");
});
builder.Services.AddControllers();
var app = builder.Build();
app.MapControllers();
app.Run();
