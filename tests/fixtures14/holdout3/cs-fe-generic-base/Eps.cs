namespace Fix;
public class Req { public int Id { get; set; } }
public abstract class BaseEp : Endpoint<Req>
{
}
public class Derived : BaseEp
{
    public override void Configure()
    {
        Delete("/derived/{Id}");
    }
    public override Task HandleAsync(Req r, CancellationToken ct) => Task.CompletedTask;
}
public abstract class GenBase<TReq> : Endpoint<TReq> where TReq : notnull
{
}
public class Derived2 : GenBase<Req>
{
    public override void Configure()
    {
        Delete("/derived2/{Id}");
    }
    public override Task HandleAsync(Req r, CancellationToken ct) => Task.CompletedTask;
}
public abstract class PlainBase<T> { public abstract void Configure(); protected void Delete(string r) { } }
public class NotAnEndpoint : PlainBase<Req>
{
    public override void Configure()
    {
        Delete("/not-an-endpoint/{Id}");
    }
    public Task HandleAsync(Req r, CancellationToken ct) => Task.CompletedTask;
}
