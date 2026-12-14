using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationModels;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(o => o.Conventions.Add(new GlobalPrefix("svc")));
var app = builder.Build();
app.MapControllers();
app.Run();

public sealed class GlobalPrefix
    : IApplicationModelConvention
{
    private readonly AttributeRouteModel _p;
    public GlobalPrefix(string p) => _p = new AttributeRouteModel(new RouteAttribute(p));
    public void Apply(ApplicationModel application)
    {
        foreach (var controller in application.Controllers)
        {
            if (controller.Filters.OfType<ApiControllerAttribute>().Any() == false) continue;
            foreach (var s in controller.Selectors)
                s.AttributeRouteModel = s.AttributeRouteModel == null ? _p : AttributeRouteModel.CombineAttributeRouteModel(_p, s.AttributeRouteModel);
        }
    }
}
