using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Data;
using Shop.Models;
namespace Shop.Controllers;
[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly AppDb _db;
    public OrdersController(AppDb db) { _db = db; }

    [HttpPost("summary")]
    public IActionResult Summary([FromBody] Customer customer)
    {
        var paid = customer.Orders.Where(o => o.Id > 0);
        return Ok(paid.Count());
    }
}
