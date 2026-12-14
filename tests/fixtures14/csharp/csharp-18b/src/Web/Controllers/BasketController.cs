using Ardalis.Specification;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Web.Controllers;
[ApiController]
[Route("baskets")]
public class BasketController : ControllerBase
{
    private readonly IReadRepository<Basket> _baskets;
    private readonly ShopContext _context;
    public BasketController(IReadRepository<Basket> baskets, ShopContext context) { _baskets = baskets; _context = context; }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(int id) => Ok(await _baskets.FirstOrDefaultAsync(new BasketWithItemsSpec(id)));

    [HttpGet("by-customer")]
    public async Task<IActionResult> ByCustomer(string name) => Ok(await _baskets.ListAsync(new BasketsOfCustomersWithBasketsSpec(name)));

    [HttpGet("open")]
    public async Task<IActionResult> Open() => Ok(await _context.Baskets.Where(b => b.CustomerId != null).WithItems().ToListAsync());
}
