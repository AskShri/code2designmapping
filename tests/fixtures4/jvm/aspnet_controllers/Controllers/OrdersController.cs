using Microsoft.AspNetCore.Mvc;

namespace Fx.Controllers;

public class OrdersController : RoutedApiBase
{
    [HttpGet("{id}")]
    public IActionResult Get(int id) => Ok();
}
