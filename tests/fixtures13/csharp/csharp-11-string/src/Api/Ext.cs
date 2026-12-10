using Microsoft.AspNetCore.Mvc;
namespace Api;
public static class MvcExt
{
    public static void UseCentralRoutePrefix(this MvcOptions opts, string prefix)
    {
        opts.Conventions.Insert(0, new RouteConvention(new RouteAttribute(prefix)));
    }
}
