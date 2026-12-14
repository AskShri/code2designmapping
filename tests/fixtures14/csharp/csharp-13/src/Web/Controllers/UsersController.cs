using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Web.Controllers;
[ApiController]
[Route("users")]
public class UsersController : ControllerBase
{
    private readonly AppDbContext _context;
    private readonly UserManager<AppUser> _userManager;
    private readonly RoleManager<AppRole> _roleManager;
    public UsersController(AppDbContext context, UserManager<AppUser> userManager, RoleManager<AppRole> roleManager)
    { _context = context; _userManager = userManager; _roleManager = roleManager; }

    [HttpGet]
    public async Task<IActionResult> List() => Ok(await _context.AppUsers.ToListAsync());

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(string id) => Ok(await _userManager.FindByIdAsync(id));

    [HttpPost("{id}/roles/{role}")]
    public async Task<IActionResult> Grant(string id, string role)
    {
        var user = await _userManager.FindByIdAsync(id);
        await _userManager.AddToRoleAsync(user, role);
        return NoContent();
    }

    [HttpGet("roles")]
    public async Task<IActionResult> Roles() => Ok(await _roleManager.Roles.ToListAsync());
}
