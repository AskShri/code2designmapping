using ContosoUniversity.Data;
using ContosoUniversity.Models;
using MediatR;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace ContosoUniversity.Pages.Instructors;

public class Delete : PageModel
{
    private readonly IMediator _mediator;

    public Delete(IMediator mediator) => _mediator = mediator;

    [BindProperty]
    public Command Data { get; set; }

    public async Task OnGetAsync(Query query)
        => Data = await _mediator.Send(query);

    public async Task<IActionResult> OnPostAsync(Command command)
    {
        await _mediator.Send(command);
        return RedirectToPage(nameof(Index));
    }

    public record Query : IRequest<Command>
    {
        public int? Id { get; init; }
    }

    public record Command : IRequest
    {
        public int? Id { get; init; }
    }

    public class QueryHandler : IRequestHandler<Query, Command>
    {
        private readonly SchoolContext _db;

        public QueryHandler(SchoolContext db) => _db = db;

        public async Task<Command> Handle(Query message, CancellationToken token)
        {
            var i = await _db.OfficeAssignments.FirstOrDefaultAsync(x => x.InstructorId == message.Id, token);
            return new Command { Id = message.Id };
        }
    }

    public class CommandHandler : IRequestHandler<Command>
    {
        private readonly SchoolContext _db;

        public CommandHandler(SchoolContext db) => _db = db;

        public async Task Handle(Command message, CancellationToken token)
        {
            var instructor = await _db.Instructors.FindAsync(message.Id);
            _db.CourseAssignments.RemoveRange(instructor.CourseAssignments);
            _db.Instructors.Remove(instructor);
        }
    }
}
