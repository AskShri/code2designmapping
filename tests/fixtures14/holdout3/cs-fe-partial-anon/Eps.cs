namespace Fix;
public class Req { public int Id { get; set; } }
public class PartialAnon : Endpoint<Req>
{
    public override void Configure()
    {
        Verbs(Http.GET, Http.PUT);
        Routes("/partial/{Id}");
        AllowAnonymous(Http.GET);
        Policies("Editors");
    }
    public override Task HandleAsync(Req r, CancellationToken ct) => Task.CompletedTask;
}
