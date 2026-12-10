using Web;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews(o => o.Conventions.Add(new ApiPrefixConvention("api")));
var app = builder.Build();
app.MapControllers();
app.Run();
