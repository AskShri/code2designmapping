using Microsoft.AspNetCore.Mvc;
namespace Fx;

[Authorize]
public class AdminController : ControllerBase
{
}

[Route("pub")]
public class PublicController : ControllerBase
{
    [HttpGet("hello")]
    public IActionResult Hello() => Ok();
}
