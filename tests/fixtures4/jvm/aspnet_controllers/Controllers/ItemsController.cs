using Microsoft.AspNetCore.Mvc;

namespace Fx.Controllers;

public class ItemsController : RoutedApiBase
{
    [HttpGet("{id}")]
    public IActionResult Get(int id) => Ok();
}
