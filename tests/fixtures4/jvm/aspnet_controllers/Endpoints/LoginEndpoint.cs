using Ardalis.ApiEndpoints;
using Microsoft.AspNetCore.Mvc;

namespace Fx.Endpoints;

public class LoginEndpoint : EndpointBaseAsync
    .WithRequest<LoginRequest>
    .WithActionResult<LoginResponse>
{
    [HttpPost("api/login")]
    [SwaggerOperation(
        Summary = "Logs a user in",
        OperationId = "auth.login")
    ]
    public override async Task<ActionResult<LoginResponse>> HandleAsync(LoginRequest request, CancellationToken ct = default)
    {
        return Ok();
    }
}
