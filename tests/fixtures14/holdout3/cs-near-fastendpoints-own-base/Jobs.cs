using Fix.Data;
namespace Fix.Jobs;

// an application class named Endpoint (not FastEndpoints'): Get(...) is its own method, no route
public abstract class Endpoint<T> { protected void Get(string url) { } public abstract void Configure(); }

public class Poller : Endpoint<int>
{
  public override void Configure() { Get("/remote/status"); }
}
