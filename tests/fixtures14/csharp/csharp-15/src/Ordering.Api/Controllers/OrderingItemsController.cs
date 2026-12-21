using Microsoft.AspNetCore.Mvc;
namespace Ordering.Api;
[ApiController]
[Route("items")]
public class OrderingItemsController : ControllerBase
{
    [HttpGet("")]
    public IActionResult Get() => Ok();
}
