using Microsoft.AspNetCore.Mvc;
namespace Web.Controllers;

[Route("account")]
public class AccountController : Controller
{
    [HttpPost("login")]
    public IActionResult Login(string user, string password) => View();
}
