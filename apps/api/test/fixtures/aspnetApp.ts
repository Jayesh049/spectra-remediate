/**
 * A classic ASP.NET Web API application with the shape of a real audited one (5 Oct 2026): its root
 * web.config has no error page, no header removals and no security headers, the removals someone
 * tried are left in comments, and the Views and NuGet package copies of web.config sit beside it.
 * Every value is made up when the fixture is built; no real configuration is stored here.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { writeZip } from './makeZip';

export const APP = 'Api/WebApp';

const password = () => `pw-${Math.random().toString(36).slice(2)}`;

export const auditedWebConfig = () => `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="Main" connectionString="Data Source=db.local;User ID=app;Password=${password()};" />
  </connectionStrings>
  <system.web>
    <compilation debug="false" targetFramework="4.7.2" />
    <httpRuntime targetFramework="4.7.2" />
  </system.web>
  <system.webServer>
    <handlers>
      <remove name="TRACEVerbHandler" />
      <add name="ExtensionlessUrlHandler-Integrated-4.0" path="*." verb="*" type="System.Web.Handlers.TransferRequestHandler" />
    </handlers>
    <!-- <httpProtocol>
      <customHeaders>
        <remove name="X-Powered-By" />
        <add name="X-Frame-Options" value="DENY" />
      </customHeaders>
    </httpProtocol> -->
  </system.webServer>
  <runtime>
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <dependentAssembly>
        <assemblyIdentity name="System.Web.Mvc" publicKeyToken="31bf3856ad364e35" />
      </dependentAssembly>
    </assemblyBinding>
  </runtime>
</configuration>
`;

export const auditedGlobal = `using System.Web;
namespace WebApp
{
  public class WebApiApplication : HttpApplication
  {
    protected void Application_Start()
    {
      GlobalConfiguration.Configure(WebApiConfig.Register);
    }

    // protected void Application_PreSendRequestHeaders(object sender, EventArgs e)
    // {
    //   HttpContext.Current.Response.Headers.Remove("Server");
    // }
  }
}
`;

export const hardenedWebConfig = `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <customErrors mode="On" defaultRedirect="~/Error.html" redirectMode="ResponseRewrite" />
    <httpRuntime targetFramework="4.7.2" enableVersionHeader="false" />
  </system.web>
  <system.webServer>
    <security>
      <requestFiltering removeServerHeader="true">
        <verbs>
          <add verb="TRACE" allowed="false" />
          <add verb="TRACK" allowed="false" />
        </verbs>
      </requestFiltering>
    </security>
    <httpProtocol>
      <customHeaders>
        <remove name="X-Powered-By" />
        <add name="X-Content-Type-Options" value="nosniff" />
        <add name="Strict-Transport-Security" value="max-age=31536000" />
        <add name="Content-Security-Policy" value="default-src 'self'; frame-ancestors 'none'" />
        <add name="Referrer-Policy" value="strict-origin-when-cross-origin" />
        <add name="Permissions-Policy" value="geolocation=(), camera=()" />
      </customHeaders>
    </httpProtocol>
  </system.webServer>
</configuration>
`;

const controller = `using System.Net;
using System.Net.Http;
using System.Web.Http;

namespace WebApp.Controllers
{
  public class ReadingsController : ApiController
  {
    [HttpPost]
    public HttpResponseMessage Push([FromBody] string reading)
    {
      return Request.CreateResponse(HttpStatusCode.OK, "Success");
    }
  }
}
`;

/** The application's files, keyed by repository-relative path. */
export function auditedApp(): Record<string, string> {
  return {
    [`${APP}/Web.config`]: auditedWebConfig(),
    [`${APP}/Global.asax`]: '<%@ Application Codebehind="Global.asax.cs" Inherits="WebApp.WebApiApplication" Language="C#" %>',
    [`${APP}/Global.asax.cs`]: auditedGlobal,
    [`${APP}/Controllers/ReadingsController.cs`]: controller,
    [`${APP}/packages.config`]: '<packages>\n  <package id="Microsoft.AspNet.Mvc" version="5.2.7" targetFramework="net472" />\n</packages>\n',
    [`${APP}/Views/Web.config`]: '<configuration><system.web><compilation><assemblies /></compilation></system.web></configuration>',
    [`${APP}/packages/Microsoft.AspNet.WebApi.HelpPage.5.2.7/Content/Areas/HelpPage/Views/Web.config`]: '<configuration />',
  };
}

/** The application as a ZIP, the way a person uploads it. */
export function auditedAppZip(files: Record<string, string> = auditedApp()): Buffer {
  const target = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-aspnet-')), 'webapp.zip');
  writeZip(target, Object.entries(files).map(([name, body]) => ({ name, body })));
  const zip = fs.readFileSync(target);
  fs.rmSync(path.dirname(target), { recursive: true, force: true });
  return zip;
}
