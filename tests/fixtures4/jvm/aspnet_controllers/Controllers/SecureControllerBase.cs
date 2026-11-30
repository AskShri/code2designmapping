using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Fx.Controllers;

[ApiController]
[Authorize]
public abstract class SecureControllerBase : ControllerBase
{
}
