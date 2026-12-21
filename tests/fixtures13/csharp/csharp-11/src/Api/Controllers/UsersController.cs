using Microsoft.AspNetCore.Mvc;
namespace Api.Controllers;

[ApiController]
[Route("users")]
public class UsersController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok();
}
