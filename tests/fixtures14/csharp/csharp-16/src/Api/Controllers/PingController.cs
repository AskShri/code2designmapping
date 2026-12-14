using Microsoft.AspNetCore.Mvc;
namespace Api;
[ApiController]

public class PingController : ControllerBase
{
    [HttpGet("ping")]
    public IActionResult Get() => Ok();
}
