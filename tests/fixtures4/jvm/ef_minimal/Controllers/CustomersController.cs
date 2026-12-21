using Microsoft.AspNetCore.Mvc;
using Shop.Data;

namespace Shop.Controllers;

[ApiController]
[Route("api/[controller]")]
public class CustomersController : ControllerBase
{
    private readonly ShopDb _db;
    public CustomersController(ShopDb db) { _db = db; }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] Customer c)
    {
        _db.Customers.Add(c);
        await _db.SaveChangesAsync();
        return Ok();
    }
}
