using Microsoft.AspNetCore.Mvc;
namespace Web.Controllers.Api;

[ApiController]
[Route("products")]
public class ProductsApiController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok();
}
