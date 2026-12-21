using AutoMapper;
using AutoMapper.QueryableExtensions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Web.Controllers;
[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private readonly ShopContext _context;
    private readonly IMapper _mapper;
    public OrdersController(ShopContext context, IMapper mapper) { _context = context; _mapper = mapper; }

    [HttpGet("with-user")]
    public async Task<IActionResult> WithUser()
    {
        return Ok(await _context.Orders.Include(o => o.User).ToListAsync());
    }

    [HttpGet("by-user")]
    public async Task<IActionResult> ByUser(string name)
    {
        return Ok(await _context.Orders.Where(o => o.User.DisplayName == name).ToListAsync());
    }

    [HttpGet("dto")]
    public async Task<IActionResult> Dto()
    {
        return Ok(await _context.Orders.ProjectTo<OrderDto>(_mapper.ConfigurationProvider).ToListAsync());
    }

    [HttpPost("cart-summary")]
    public IActionResult CartSummary([FromBody] Cart cart)
    {
        // an in-memory request body: no query at all
        var names = cart.Orders.Select(o => o.Product.Name).ToList();
        return Ok(names);
    }
}
