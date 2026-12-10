using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDb>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddIdentityCore<AppUser>().AddEntityFrameworkStores<AppDb>().AddApiEndpoints();
var app = builder.Build();
app.MapIdentityApi<AppUser>();
app.Run();

public class AppUser : IdentityUser { }
public interface IUnitOfWork<TKey, TCtx> { }
public class AppDb(DbContextOptions<AppDb> options) : IdentityDbContext<AppUser>(options), IUnitOfWork<int, AppDb>
{
}
