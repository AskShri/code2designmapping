using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Web.Controllers;
[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private readonly ShopContext _context;
    public OrdersController(ShopContext context) { _context = context; }

    [HttpGet("dto")]
    public async Task<IActionResult> Dtos()
    {
        IQueryable<OrderDto> query = _context.Orders.Select(o => new OrderDto { Id = o.Id, Name = o.Name });
        var list = await query.ToListAsync();
        return Ok(list);
    }

    [HttpGet("names")]
    public async Task<IActionResult> Names()
    {
        IQueryable<string> names = _context.Orders.Select(o => o.Name);
        return Ok(await names.ToListAsync());
    }

    [HttpGet("padded")]
    public IActionResult Padded()
    {
        var orders = _context.Orders.Where(o => o.Active).ToList();
        orders.Add(new Order { Name = "placeholder" });
        return Ok(orders);
    }

    [HttpGet("detailed")]
    public async Task<IActionResult> Detailed()
    {
        var query = _context.Orders.AsQueryable();
        query = query.WithLines();
        return Ok(await query.ToListAsync());
    }
}
