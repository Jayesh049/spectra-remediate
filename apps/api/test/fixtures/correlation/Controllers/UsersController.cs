using Layered.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Layered.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize]
    public class UsersController : ControllerBase
    {
        private readonly UserService _service;

        public UsersController(UserService service) => _service = service;

        [HttpGet("search")]
        public IActionResult Search(string name)
        {
            return Ok(_service.Search(name));
        }

        [HttpGet("{id:int}")]
        [AllowAnonymous]
        public IActionResult Get(int id)
        {
            var user = _service.Load(id);
            return user is null ? NotFound() : Ok(user);
        }
    }
}
