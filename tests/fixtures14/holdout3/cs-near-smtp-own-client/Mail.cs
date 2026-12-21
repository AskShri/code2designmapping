using Microsoft.AspNetCore.Mvc;
namespace Fix;

// the application's own SmtpClient type (no mail library in scope): its Send is no mail relay call
public class SmtpClient { public Task SendAsync(string message) => Task.CompletedTask; }

public class Notifier
{
  public async Task NotifyAsync(string text)
  {
    var client = new SmtpClient();
    await client.SendAsync(text);
  }
}

[ApiController]
[Route("invites")]
public class InvitesController(Notifier notifier) : ControllerBase
{
  [HttpPost]
  public async Task Send(string to) => await notifier.NotifyAsync(to);
}
