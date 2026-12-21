using Microsoft.AspNetCore.Mvc;
namespace Shop.Api.Controllers;

[ApiController]
[Route("api/[controller]")]
public class PingController : ControllerBase
{
    [HttpGet]
    public string Get() => "pong";
}
