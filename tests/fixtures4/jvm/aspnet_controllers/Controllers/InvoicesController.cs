using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Fx.Controllers;

[Route("api/invoices")]
public class InvoicesController : SecureControllerBase
{
    [HttpGet]
    public IActionResult List() => Ok();

    [Route("export")]
    public IActionResult Export() => Ok();

    [HttpPost("{id}/pay"), Authorize(Roles = "Billing")]
    public IActionResult Pay(int id) => Ok();

    [HttpDelete("{id}")] public IActionResult Remove(int id) => Ok();
}
