using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
namespace Web.Controllers;
[ApiController]
[Route("account")]
public class AccountController : ControllerBase
{
    private readonly SignInManager<IdentityUser> _signInManager;
    private readonly UserManager<IdentityUser> _userManager;
    public AccountController(SignInManager<IdentityUser> signInManager, UserManager<IdentityUser> userManager)
    {
        _signInManager = signInManager;
        _userManager = userManager;
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginModel model)
    {
        var result = await _signInManager.PasswordSignInAsync(model.Email, model.Password, false, false);
        return result.Succeeded ? Ok() : Unauthorized();
    }

    [HttpPost("forgot")]
    public async Task<IActionResult> Forgot(LoginModel model)
    {
        var user = await _userManager.FindByEmailAsync(model.Email);
        var token = await _userManager.GeneratePasswordResetTokenAsync(user);
        return Ok(token);
    }
}
public record LoginModel(string Email, string Password);
