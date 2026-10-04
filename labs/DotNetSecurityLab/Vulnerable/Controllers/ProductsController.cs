// SQL injection module (Vulnerable). Each action builds SQL from request text.
using Dapper;
using Lab.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Lab.Vulnerable.Controllers;

[ApiController]
[Route("api/products")]
public class ProductsController : ControllerBase
{
    private readonly LabDb _db;
    private readonly LabConnectionString _connectionString;

    public ProductsController(LabDb db, LabConnectionString connectionString)
    {
        _db = db;
        _connectionString = connectionString;
    }

    /// <summary>EF Core raw SQL with the name glued into the statement.</summary>
    [HttpGet("search")]
    public IActionResult Search(string name)
    {
        var products = _db.Products.FromSqlRaw("SELECT * FROM Products WHERE Name = '" + name + "'").ToList();
        return Ok(products.Select(ProductView.From));
    }

    /// <summary>ADO.NET command text built by concatenation.</summary>
    [HttpGet("by-sku/{sku}")]
    public IActionResult BySku(string sku)
    {
        using var connection = _connectionString.OpenConnection();
        using var command = new SqliteCommand("SELECT Id, Sku, Name, Category, Price FROM Products WHERE Sku = '" + sku + "'", connection);
        using var reader = command.ExecuteReader();
        var rows = new List<ProductView>();
        while (reader.Read())
        {
            rows.Add(new ProductView(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), (decimal)reader.GetDouble(4)));
        }
        return Ok(rows);
    }

    /// <summary>Dapper with the category glued into the statement.</summary>
    [HttpGet("dapper")]
    public IActionResult ByCategory(string category)
    {
        using var connection = _connectionString.OpenConnection();
        var sql = "SELECT Id, Sku, Name, Category, Price FROM Products WHERE Category = '" + category + "'";
        var rows = connection.Query<ProductRow>(sql).Select(r => new ProductView(r.Id, r.Sku, r.Name, r.Category, (decimal)r.Price));
        return Ok(rows.ToList());
    }

    /// <summary>Dynamic ORDER BY taken straight from the query string.</summary>
    [HttpGet]
    public IActionResult List(string sort = "Name")
    {
        var products = _db.Products.FromSqlRaw("SELECT * FROM Products ORDER BY " + sort).ToList();
        return Ok(products.Select(ProductView.From));
    }

    private sealed class ProductRow
    {
        public int Id { get; set; }
        public string Sku { get; set; } = "";
        public string Name { get; set; } = "";
        public string Category { get; set; } = "";
        public double Price { get; set; }
    }
}
