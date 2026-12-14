using MediatR;
using Microsoft.AspNetCore.Mvc;
namespace Web.Controllers;
[ApiController]
[Route("products")]
public class ProductsController : ControllerBase
{
    private readonly ISender _sender;
    public ProductsController(ISender sender) { _sender = sender; }

    [HttpGet]
    public async Task<IActionResult> List() => Ok(await _sender.Send(new GetProducts()));

    [HttpDelete("{id}")]
    public async Task<IActionResult> Delete(int id)
    {
        var command = new DeleteProduct(id);
        await _sender.Send(command);
        return NoContent();
    }

    [HttpPut("{id}")]
    public async Task<IActionResult> Rename([FromBody] RenameProduct command)
    {
        await _sender.Send(command);
        return NoContent();
    }
}
