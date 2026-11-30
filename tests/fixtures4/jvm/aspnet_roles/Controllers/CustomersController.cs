using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Data;

namespace Shop.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Roles = "Admin")]
public class CustomersController : ControllerBase
{
    private readonly AppDbContext _context;
    public CustomersController(AppDbContext context) { _context = context; }

    [HttpGet]
    public async Task<IActionResult> List() => Ok(await _context.Customers.ToListAsync());

    [HttpPost]
    [Authorize(Policy = "CanWrite")]
    public async Task<IActionResult> Create([FromBody] Customer c)
    {
        _context.Customers.Add(c);
        await _context.SaveChangesAsync();
        return Ok();
    }
}
