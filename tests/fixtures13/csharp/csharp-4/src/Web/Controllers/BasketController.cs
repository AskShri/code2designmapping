using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Web.Data;
using Web.Entities;
using Web.Specifications;

namespace Web.Controllers;

[ApiController]
[Route("api/basket")]
[Authorize]
public class BasketController : ControllerBase
{
    private readonly IRepository<Basket> _basketRepository;

    public BasketController(IRepository<Basket> basketRepository)
    {
        _basketRepository = basketRepository;
    }

    [HttpGet]
    public async Task<ActionResult<Basket>> Get()
    {
        var spec = new BasketWithItemsSpecification(User.Identity!.Name!);
        var basket = await _basketRepository.FirstOrDefaultAsync(spec);
        return basket is null ? NotFound() : basket;
    }
}
