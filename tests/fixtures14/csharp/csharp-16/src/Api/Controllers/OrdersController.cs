using Microsoft.AspNetCore.Mvc;
namespace Api;
[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    [HttpGet("")]
    public IActionResult Get() => Ok();
}
