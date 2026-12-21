using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
namespace Notes.Data;
public class Note { public int Id { get; set; } }
public class NotesDbContext(DbContextOptions<NotesDbContext> options) : DbContext(options)
{
  public DbSet<Note> Notes { get; set; }
}
[ApiController]
[Route("notes")]
public class NotesController(NotesDbContext db) : ControllerBase
{
  [HttpGet]
  public List<Note> List() => db.Notes.ToList();
}
