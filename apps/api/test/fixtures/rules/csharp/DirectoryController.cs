// Fixtures for LDAP and XPath injection in C# (coverage wave 1).
using System.DirectoryServices;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

public class DirectoryController : Controller
{
    public IActionResult Find(string user)
    {
        // ruleid: aise.csharp.ldapi.tainted-filter
        var searcher = new DirectorySearcher("(&(objectClass=user)(sAMAccountName=" + user + "))");
        // ok: aise.csharp.ldapi.tainted-filter
        var everyone = new DirectorySearcher("(objectClass=user)");
        return Ok(new { one = searcher.FindOne(), all = everyone.FindAll() });
    }

    public IActionResult FindByFilter(string user)
    {
        var searcher = new DirectorySearcher();
        // ruleid: aise.csharp.ldapi.tainted-filter
        searcher.Filter = $"(sAMAccountName={user})";
        return Ok(searcher.FindOne());
    }

    public IActionResult Price(string title)
    {
        var doc = new XmlDocument();
        doc.Load("catalogue.xml");
        // ruleid: aise.csharp.xpathi.tainted-expression
        var nodes = doc.SelectNodes("//book[title='" + title + "']/price");
        // ok: aise.csharp.xpathi.tainted-expression
        var all = doc.SelectNodes("//book/price");
        return Ok(new { nodes, all });
    }
}
