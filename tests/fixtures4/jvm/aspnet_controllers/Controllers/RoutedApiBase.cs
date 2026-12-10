using Microsoft.AspNetCore.Mvc;

namespace Fx.Controllers;

[ApiController]
[Route("api/[controller]")]
public abstract class RoutedApiBase : ControllerBase
{
}
