using Microsoft.AspNetCore.Diagnostics.HealthChecks;
namespace Fix;
public static class Extensions
{
  private const string HealthEndpointPath = "/health";
  private const string AlivenessEndpointPath = "/alive";

  public static WebApplication MapDefaultEndpoints(this WebApplication app)
  {
    if (app.Environment.IsDevelopment())
    {
      app.MapHealthChecks(HealthEndpointPath);
      app.MapHealthChecks(AlivenessEndpointPath, new HealthCheckOptions { Predicate = r => r.Tags.Contains("live") });
    }
    return app;
  }
}
