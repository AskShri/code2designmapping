using Microsoft.AspNetCore.Authorization;
public class Startup
{
    private static void UseFrontend(IApplicationBuilder app)
    {
        app.UseStaticFiles();
    }

    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAuthentication().AddJwtBearer();
        services.AddAuthorization(options =>
        {
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        });
        services.AddControllers();
    }

    public void Configure(IApplicationBuilder app)
    {
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        UseFrontend(app);
        app.UseEndpoints(e => e.MapGet("/api/orders", () => "x"));
    }
}
