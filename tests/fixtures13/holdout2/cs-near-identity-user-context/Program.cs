using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

// A user-only Identity context, no role type registered and no external login provider:
// no role tables and no user-logins table.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<UsersDb>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddAuthentication(IdentityConstants.ApplicationScheme).AddIdentityCookies();
builder.Services.AddIdentityCore<IdentityUser>()
    .AddEntityFrameworkStores<UsersDb>()
    .AddSignInManager()
    .AddApiEndpoints();

var app = builder.Build();
app.MapIdentityApi<IdentityUser>();
app.MapGet("/me/{id}", async (string id, UserManager<IdentityUser> users) => (await users.FindByIdAsync(id))?.UserName);
app.Run();

public class UsersDb(DbContextOptions<UsersDb> options) : IdentityUserContext<IdentityUser>(options)
{
}
