using Microsoft.AspNetCore.Http;

public class TrustSession
{
    public void Bad(HttpContext http)
    {
        // ruleid: aise.csharp.trust.tainted-session
        http.Session.SetString("role", Request.Query["role"]);
    }

    public void AlsoBad()
    {
        // ruleid: aise.csharp.trust.tainted-session
        Session["email"] = Request.Form["email"];
    }

    public void Ok(ISession session)
    {
        // ok: aise.csharp.trust.tainted-session
        session.SetString("role", "user");
    }
}
