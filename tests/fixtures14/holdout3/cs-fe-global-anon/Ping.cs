using FastEndpoints;
namespace Fix;
public class Ping : EndpointWithoutRequest<string>
{
    public override void Configure()
    {
        Get("/ping");
    }
    public override Task<string> ExecuteAsync(CancellationToken ct) => Task.FromResult("pong");
}
