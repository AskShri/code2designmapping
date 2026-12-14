using FastEndpoints;
using Fix.Data;
namespace Fix.Widgets;

public class GetWidgetRequest
{
  public const string Route = "/widgets/{WidgetId:int}";
  public int WidgetId { get; set; }
}

// FastEndpoints: the route is declared by the verb method called in Configure()
public class GetWidget(AppDbContext db) : Endpoint<GetWidgetRequest, Widget>
{
  public override void Configure()
  {
    Get(GetWidgetRequest.Route);
    AllowAnonymous();
  }

  public override async Task HandleAsync(GetWidgetRequest req, CancellationToken ct)
  {
    var w = await db.Widgets.FindAsync(req.WidgetId);
    await Send.OkAsync(w!, ct);
  }
}

public class ListWidgets(AppDbContext db) : EndpointWithoutRequest<List<Widget>>
{
  public override void Configure()
  {
    Get("/widgets");
  }

  public override async Task<List<Widget>> ExecuteAsync(CancellationToken ct)
  {
    return db.Widgets.ToList();
  }
}
