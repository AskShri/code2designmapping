using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Data;
using Shop.Models;

namespace Shop.Controllers;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly ShopContext _context;

    public OrdersController(ShopContext context)
    {
        _context = context;
    }

    // GET api/orders?status=open
    [HttpGet]
    public async Task<ActionResult<List<Order>>> List(string? status, bool withCustomer)
    {
        var query = _context.Orders.AsQueryable();
        if (!string.IsNullOrEmpty(status))
        {
            query = query.Where(o => o.Status == status);
        }
        if (withCustomer)
        {
            query = query.Include(o => o.Customer);
        }
        return await query.ToListAsync();
    }

    // GET api/orders/5
    [HttpGet("{id}")]
    public async Task<ActionResult<Order>> Get(int id)
    {
        var order = await _context.Orders
            .Include(o => o.OrderItems)
                .ThenInclude(i => i.Product)
            .FirstOrDefaultAsync(o => o.Id == id);
        return order is null ? NotFound() : order;
    }
}
