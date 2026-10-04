// Fixtures for aise.csharp.sqli.tainted-sql-string, aise.csharp.xss.tainted-html and aise.csharp.path.tainted-path.
using System.Data.SqlClient;
using System.IO;
using System.Net;
using Dapper;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Fixtures.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class UsersController : ControllerBase
    {
        private readonly AppDb _db;
        private readonly SqlConnection _connection;

        [HttpGet("search")]
        public IActionResult Search(string name)
        {
            // ruleid: aise.csharp.sqli.tainted-sql-string
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", _connection);
            return Ok(cmd.ExecuteReader());
        }

        [HttpGet("by-email")]
        public IActionResult ByEmail([FromQuery] string email)
        {
            // ruleid: aise.csharp.sqli.tainted-sql-string
            var users = _db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Email = '{email}'").ToList();
            return Ok(users);
        }

        [HttpGet("dapper")]
        public IActionResult Dapper()
        {
            string city = Request.Query["city"];
            var sql = "SELECT * FROM Users WHERE City = '" + city + "'";
            // ruleid: aise.csharp.sqli.tainted-sql-string
            var rows = _connection.Query<User>(sql);
            return Ok(rows);
        }

        [HttpDelete("{id}")]
        public IActionResult Delete(string id)
        {
            var command = _connection.CreateCommand();
            // ruleid: aise.csharp.sqli.tainted-sql-string
            command.CommandText = "DELETE FROM Users WHERE Id = " + id;
            return Ok(command.ExecuteNonQuery());
        }

        [HttpGet("safe")]
        public IActionResult Safe(string name, int age)
        {
            // ok: aise.csharp.sqli.tainted-sql-string
            var byName = _db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}").ToList();
            // ok: aise.csharp.sqli.tainted-sql-string
            var rows = _connection.Query<User>("SELECT * FROM Users WHERE Name = @Name", new { Name = name });
            // ok: aise.csharp.sqli.tainted-sql-string
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Age > " + age, _connection);
            return Ok(rows);
        }

        [HttpGet("greet")]
        public IActionResult Greet(string name)
        {
            // ruleid: aise.csharp.xss.tainted-html
            return Content("<h1>Hello " + name + "</h1>", "text/html");
        }

        [HttpGet("greet-safe")]
        public IActionResult GreetSafe(string name)
        {
            var encoded = WebUtility.HtmlEncode(name);
            // ok: aise.csharp.xss.tainted-html
            return Content("<h1>Hello " + encoded + "</h1>", "text/html");
        }

        [HttpGet("banner")]
        public HtmlString Banner()
        {
            string message = Request.Query["message"];
            // ruleid: aise.csharp.xss.tainted-html
            return new HtmlString("<div class='banner'>" + message + "</div>");
        }

        [HttpGet("download")]
        public IActionResult Download(string file)
        {
            // ruleid: aise.csharp.path.tainted-path
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/files", file));
            return File(bytes, "application/octet-stream");
        }

        [HttpGet("download-safe")]
        public IActionResult DownloadSafe(string file)
        {
            var name = Path.GetFileName(file);
            // ok: aise.csharp.path.tainted-path
            var bytes = System.IO.File.ReadAllBytes(Path.Combine("/srv/files", name));
            return File(bytes, "application/octet-stream");
        }
    }
}
