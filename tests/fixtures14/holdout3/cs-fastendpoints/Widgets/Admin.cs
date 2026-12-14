using FastEndpoints;
using Fix.Data;
namespace Fix.Widgets;

public class AdminGroup : Group
{
  public AdminGroup()
  {
    Configure("admin", ep => ep.Description(d => d.WithTags("admin")));
  }
}

public static class Routes
{
  public const string Purge = "purge/{Id:int}";
}

// Verbs + Routes, a group prefix, a role requirement
public class PurgeWidget(AppDbContext db) : EndpointWithoutRequest
{
  public override void Configure()
  {
    Verbs(Http.POST, Http.DELETE);
    Routes(Routes.Purge);
    Group<AdminGroup>();
    Roles("Admin");
  }

  public override async Task HandleAsync(CancellationToken ct)
  {
    db.Widgets.RemoveRange(db.Widgets);
    await db.SaveChangesAsync(ct);
  }
}

// interpolated route made of nameof()
public class CountWidgets(AppDbContext db) : EndpointWithoutRequest<int>
{
  public override void Configure()
  {
    Get($"/{nameof(Widget)}s/count");
    AllowAnonymous();
    Options(b => b.WithName("count"));
  }

  public override async Task<int> ExecuteAsync(CancellationToken ct) => db.Widgets.Count();
}
