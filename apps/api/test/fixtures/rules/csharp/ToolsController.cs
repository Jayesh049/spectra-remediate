// Fixtures for aise.csharp.cmdi.tainted-command, aise.csharp.ssrf.tainted-url,
// aise.csharp.deserialize.unsafe-formatter and aise.csharp.xxe.unsafe-parser.
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Xml;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

namespace Fixtures.Controllers
{
    public class ToolsController : Controller
    {
        private readonly HttpClient _httpClient;

        public IActionResult Ping(string host)
        {
            // ruleid: aise.csharp.cmdi.tainted-command
            var process = Process.Start("ping", "-c 1 " + host);
            return Ok();
        }

        public IActionResult Lookup(string domain)
        {
            var info = new ProcessStartInfo
            {
                Arguments = "/c nslookup " + domain,
                FileName = "cmd.exe",
            };
            // ruleid: aise.csharp.cmdi.tainted-command
            Process.Start(info);
            return Ok();
        }

        public IActionResult Trace(string target)
        {
            var psi = new ProcessStartInfo("traceroute");
            psi.Arguments = target;
            // ruleid: aise.csharp.cmdi.tainted-command
            Process.Start(psi);
            return Ok();
        }

        public IActionResult Uptime()
        {
            // ok: aise.csharp.cmdi.tainted-command
            Process.Start("uptime");
            return Ok();
        }

        public async Task<IActionResult> Fetch(string url)
        {
            // ruleid: aise.csharp.ssrf.tainted-url
            var body = await _httpClient.GetStringAsync(url);
            return Content(body);
        }

        public async Task<IActionResult> Profile(string user)
        {
            // ok: aise.csharp.ssrf.tainted-url
            var body = await _httpClient.GetStringAsync($"https://api.example.com/users/{user}");
            return Content(body);
        }

        public object Restore(Stream input)
        {
            // ruleid: aise.csharp.deserialize.unsafe-formatter
            var formatter = new BinaryFormatter();
            return formatter.Deserialize(input);
        }

        public object Parse(string json)
        {
            var settings = new JsonSerializerSettings
            {
                // ruleid: aise.csharp.deserialize.unsafe-formatter
                TypeNameHandling = TypeNameHandling.All,
            };
            return JsonConvert.DeserializeObject(json, settings);
        }

        public object ImportEntity()
        {
            var document = new XmlDocument();
            document.Load(Request.Body);
            foreach (XmlElement item in document.SelectNodes("Entities/Entity"))
            {
                string typeName = item.GetAttribute("Type");
                // ruleid: aise.csharp.deserialize.tainted-type
                var serializer = new XmlSerializer(Type.GetType(typeName));
                return serializer.Deserialize(new StringReader(item.InnerXml));
            }
            return null;
        }

        public object ImportProducts(Stream input)
        {
            // ok: aise.csharp.deserialize.tainted-type
            var serializer = new XmlSerializer(typeof(Product[]));
            return serializer.Deserialize(input);
        }

        public XmlDocument Load(Stream input)
        {
            var settings = new XmlReaderSettings();
            // ruleid: aise.csharp.xxe.unsafe-parser
            settings.DtdProcessing = DtdProcessing.Parse;
            var doc = new XmlDocument();
            doc.Load(XmlReader.Create(input, settings));
            return doc;
        }

        public XmlDocument LoadSafe(Stream input)
        {
            // ok: aise.csharp.xxe.unsafe-parser
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
            var doc = new XmlDocument();
            doc.Load(XmlReader.Create(input, settings));
            return doc;
        }
    }
}
