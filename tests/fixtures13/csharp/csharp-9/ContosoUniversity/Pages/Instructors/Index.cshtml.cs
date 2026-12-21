using ContosoUniversity.Data;
using ContosoUniversity.Models;
using MediatR;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace ContosoUniversity.Pages.Instructors;

public class Index : PageModel
{
    private readonly IMediator _mediator;

    public Index(IMediator mediator) => _mediator = mediator;

    public List<Instructor> Data { get; private set; }

    public async Task OnGetAsync(Query query)
        => Data = await _mediator.Send(query);

    public record Query : IRequest<List<Instructor>>;

    public class Handler : IRequestHandler<Query, List<Instructor>>
    {
        private readonly SchoolContext _db;

        public Handler(SchoolContext db) => _db = db;

        public Task<List<Instructor>> Handle(Query message, CancellationToken token)
            => _db.Instructors.OrderBy(i => i.LastName).ToListAsync(token);
    }
}
