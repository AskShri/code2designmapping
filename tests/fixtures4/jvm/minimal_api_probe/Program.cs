var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

// A: chain with more calls after RequireAuthorization, split over lines
var a = app.MapGroup("/a")
    .WithTags("A")
    .WithOpenApi()
    .RequireAuthorization("AdminPolicy")
    .WithName("a");
a.MapGet("/x", () => Results.Ok());

// B: separate statement split over lines (receiver alone on its line)
var b = app.MapGroup("/b");
b
    .RequireAuthorization();
b.MapGet("/x", () => Results.Ok());

// C: separate statement with whitespace before the dot
var c = app.MapGroup("/c");
c .RequireAuthorization();
c.MapGet("/x", () => Results.Ok());

// D: endpoint filter with a block lambda before RequireAuthorization
var d = app.MapGroup("/d")
    .AddEndpointFilter(async (ctx, next) => { var r = await next(ctx); return r; })
    .RequireAuthorization();
d.MapGet("/x", () => Results.Ok());

// E: nested group under a separately-authorized parent
var e = app.MapGroup("/e");
var e2 = e.MapGroup("/v1");
e.RequireAuthorization();
e2.MapGet("/x", () => Results.Ok());

// F: group-level AllowAnonymous under an authorized parent
var f = app.MapGroup("/f").RequireAuthorization();
var fpub = f.MapGroup("/pub").AllowAnonymous();
fpub.MapGet("/x", () => Results.Ok());

// G: separate statement, AllowAnonymous on a group local
var g = app.MapGroup("/g").RequireAuthorization();
var gpub = g.MapGroup("/pub");
gpub.AllowAnonymous();
gpub.MapGet("/x", () => Results.Ok());

// H: typed declaration
RouteGroupBuilder h = app.MapGroup("/h");
h.RequireAuthorization();
h.MapGet("/x", () => Results.Ok());

// I: long chain, RequireAuthorization on line 10 of the statement
var i = app.MapGroup("/i")
    .WithTags("I")
    .WithOpenApi()
    .WithDescription("x")
    .WithSummary("y")
    .WithGroupName("z")
    .ProducesProblem(500)
    .ProducesProblem(400)
    .ProducesProblem(404)
    .RequireAuthorization();
i.MapGet("/x", () => Results.Ok());

// J: MapGroup on a line of its own after the receiver
var j = app
    .MapGroup("/j")
    .RequireAuthorization();
j.MapGet("/x", () => Results.Ok());

app.MapGet("/open", () => "hi");
app.Run();
