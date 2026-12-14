using Mediator;
using Microsoft.AspNetCore.Mvc;
using Fix.Data;
namespace Fix;

public record GetWidgetQuery(int Id) : IQuery<Widget?>;
public record RenameWidgetCommand(int Id, string Name) : ICommand<bool>;
public record CountWidgets() : IRequest<int>;

// Mediator (source generator): IQueryHandler<,> and ICommandHandler<,> are the handler contracts
public class GetWidgetHandler(AppDbContext db) : IQueryHandler<GetWidgetQuery, Widget?>
{
  public async ValueTask<Widget?> Handle(GetWidgetQuery request, CancellationToken ct) =>
    await db.Widgets.FindAsync(request.Id);
}

public class RenameWidgetHandler(AppDbContext db) : ICommandHandler<RenameWidgetCommand, bool>
{
  public async ValueTask<bool> Handle(RenameWidgetCommand request, CancellationToken ct)
  {
    var w = await db.Widgets.FindAsync(request.Id);
    w!.Name = request.Name;
    await db.SaveChangesAsync(ct);
    return true;
  }
}

// control: the contract the tool already knows
public class CountWidgetsHandler(AppDbContext db) : IRequestHandler<CountWidgets, int>
{
  public async ValueTask<int> Handle(CountWidgets request, CancellationToken ct) => db.Widgets.Count();
}

[ApiController]
[Route("widgets")]
public class WidgetsController(IMediator mediator) : ControllerBase
{
  [HttpGet("{id}")]
  public async Task<Widget?> Get(int id) => await mediator.Send(new GetWidgetQuery(id));

  [HttpPut("{id}")]
  public async Task<bool> Rename(int id, string name) => await mediator.Send(new RenameWidgetCommand(id, name));

  [HttpGet("count")]
  public async Task<int> Count() => await mediator.Send(new CountWidgets());
}
