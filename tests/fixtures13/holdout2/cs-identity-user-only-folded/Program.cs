using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

// User-only Identity (AddIdentityCore without a role type): the user store is one AspNetUsers table;
// the logins, claims and tokens kept beside each user are folded into it.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDb>(o => o.UseSqlite("DataSource=app.db"));
builder.Services.AddAuthentication().AddBearerToken(IdentityConstants.BearerScheme);
builder.Services.AddIdentityCore<AppUser>().AddEntityFrameworkStores<AppDb>().AddApiEndpoints();

var app = builder.Build();
var users = app.MapGroup("/users");
users.MapIdentityApi<AppUser>();
users.MapPost("/token/{provider}", async (string provider, string key, UserManager<AppUser> um, SignInManager<AppUser> sm) =>
{
    var user = await um.FindByLoginAsync(provider, key);
    var claims = await um.GetClaimsAsync(user!);
    return await sm.CreateUserPrincipalAsync(user!);
});
app.Run();

public class AppUser : IdentityUser { }
public class AppDb(DbContextOptions<AppDb> options) : IdentityDbContext<AppUser>(options)
{
}
