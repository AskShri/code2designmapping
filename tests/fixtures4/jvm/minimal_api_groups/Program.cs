var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

// fixed in v0.5.2: authorization on the next line / as its own statement
var orders = app.MapGroup("/orders")
    .RequireAuthorization();
orders.MapGet("/{id}", (int id) => Results.Ok());

// still missed: a block lambda in the chain holds the first ';'
var admin = app.MapGroup("/admin")
    .AddEndpointFilter(async (ctx, next) =>
    {
        var result = await next(ctx);
        return result;
    })
    .RequireAuthorization("AdminPolicy");
admin.MapDelete("/cache", () => Results.Ok());

// still missed: RequireAuthorization more than 8 lines into the statement
var reports = app.MapGroup("/reports")
    .WithTags("Reports")
    .WithOpenApi()
    .WithSummary("Reports")
    .WithDescription("Reporting endpoints")
    .ProducesProblem(400)
    .ProducesProblem(404)
    .ProducesProblem(500)
    .ProducesValidationProblem()
    .RequireAuthorization();
reports.MapGet("/daily", () => Results.Ok());

// still wrong: group-level AllowAnonymous under an authorized parent
var api = app.MapGroup("/api").RequireAuthorization();
var auth = api.MapGroup("/auth").AllowAnonymous();
auth.MapPost("/login", () => Results.Ok());
api.MapGet("/me", () => Results.Ok());

app.Run();
