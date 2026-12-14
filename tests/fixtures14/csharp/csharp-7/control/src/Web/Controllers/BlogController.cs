using Microsoft.AspNetCore.Mvc;
namespace Web.Controllers;
[ApiController]
[Route("api")]
public class BlogController : ControllerBase
{
    private readonly BlogContext _context;
    public BlogController(BlogContext context) { _context = context; }

    [HttpDelete("articles/{id}")]
    public async Task<IActionResult> DeleteArticle(int id)
    {
        var article = await _context.Articles.FindAsync(id);
        _context.Articles.Remove(article);
        await _context.SaveChangesAsync();
        return NoContent();
    }

    [HttpDelete("authors/{id}")]
    public async Task<IActionResult> DeleteAuthor(int id)
    {
        var author = await _context.Authors.FindAsync(id);
        _context.Authors.Remove(author);
        await _context.SaveChangesAsync();
        return NoContent();
    }
}
