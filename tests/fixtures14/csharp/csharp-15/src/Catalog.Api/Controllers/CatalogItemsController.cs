using Microsoft.AspNetCore.Mvc;
namespace Catalog.Api;
[ApiController]
[Route("items")]
public class CatalogItemsController : ControllerBase
{
    [HttpGet("")]
    public IActionResult Get() => Ok();
}
