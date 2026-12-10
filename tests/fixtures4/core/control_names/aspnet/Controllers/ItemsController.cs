using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
[Route("items")]
public class ItemsController : ControllerBase
{
    [Authorize]
    [HttpGet("")]
    public IActionResult List() { return Ok(); }

    [Authorize(Roles = "Admin")]
    [HttpDelete("{id}")]
    public IActionResult Delete(string id) { return Ok(); }
}
