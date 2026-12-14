using Microsoft.AspNetCore.Mvc;
using MimeKit;
namespace Fix;

public interface IEmailSender { Task SendEmailAsync(string to, string subject); }

public class MimeKitEmailSender : IEmailSender
{
  public async Task SendEmailAsync(string to, string subject)
  {
    using var client = new MailKit.Net.Smtp.SmtpClient();
    await client.ConnectAsync("mail.internal", 25, false);
    using var message = new MimeMessage();
    message.Subject = subject;
    await client.SendAsync(message);
    await client.DisconnectAsync(true);
  }
}

[ApiController]
[Route("invites")]
public class InvitesController(IEmailSender emailSender) : ControllerBase
{
  [HttpPost]
  public async Task Send(string to) => await emailSender.SendEmailAsync(to, "hello");
}
