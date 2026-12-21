using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Data;

namespace Shop.Controllers;

[ApiController]
[Route("api/[controller]")]
public class CustomersController : ControllerBase
{
    private readonly ShopContext _db;
    public CustomersController(ShopContext db) { _db = db; }

    [HttpGet("by-email/{email}")]
    public IActionResult ByEmail(string email) => Ok(_db.Customers.Where(c => c.Email == email).ToList());

    [HttpGet]
    public async Task<IActionResult> List() => Ok(await _db.Customers.ToListAsync());
}
