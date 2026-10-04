// Fixtures for open redirects in ASP.NET Core controllers.
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers
{
    public class AccountController : Controller
    {
        [HttpGet]
        public IActionResult Back(string returnUrl)
        {
            // ruleid: aise.csharp.redirect.tainted-url
            return Redirect(returnUrl);
        }

        [HttpGet]
        public IActionResult BackLocal(string returnUrl)
        {
            // ok: aise.csharp.redirect.tainted-url
            return LocalRedirect(returnUrl);
        }

        [HttpGet]
        public IActionResult BackChecked(string returnUrl)
        {
            if (Url.IsLocalUrl(returnUrl))
            {
                // ok: aise.csharp.redirect.tainted-url
                return Redirect(returnUrl);
            }
            return RedirectToAction("Index", "Home");
        }

        [HttpGet]
        public IActionResult Home()
        {
            // ok: aise.csharp.redirect.tainted-url
            return Redirect("/home");
        }
    }
}
