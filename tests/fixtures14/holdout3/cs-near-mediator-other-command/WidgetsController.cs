using Mediator;
using Microsoft.AspNetCore.Mvc;
using Fix.Data;
namespace Fix;

public record ArchiveWidgetCommand(int Id) : ICommand;
public record PurgeAuditCommand() : ICommand;

// handles another command than the one the route sends
public class PurgeAuditHandler(AppDbContext db) : ICommandHandler<PurgeAuditCommand>
{
  public async ValueTask<Unit> Handle(PurgeAuditCommand request, CancellationToken ct)
  {
    db.AuditEntries.RemoveRange(db.AuditEntries);
    await db.SaveChangesAsync(ct);
    return Unit.Value;
  }
}

[ApiController]
[Route("widgets")]
public class WidgetsController(IMediator mediator) : ControllerBase
{
  [HttpPost("{id}/archive")]
  public async Task Archive(int id) => await mediator.Send(new ArchiveWidgetCommand(id));
}
