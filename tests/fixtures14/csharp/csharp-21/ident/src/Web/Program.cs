var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var features = builder.Configuration.GetSection("Features").Get<FeatureOptions>();
if (features.IsDeviceLoginEnabled)
{
    app.UseSwagger();
    app.UseSwaggerUI();
}
app.MapGet("/api/orders", () => Results.Ok());
app.Run();
public class FeatureOptions { public bool IsDeviceLoginEnabled { get; set; } }
