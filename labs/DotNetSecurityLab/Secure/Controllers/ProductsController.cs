// SQL injection module (Secure). Values travel as parameters; identifiers come from an allow-list.
using Dapper;
using Lab.Shared;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Lab.Secure.Controllers;

[ApiController]
[Route("api/products")]
public class ProductsController : ControllerBase
{
    private static readonly IReadOnlyDictionary<string, string> SortColumns = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["name"] = "Name",
        ["price"] = "Price",
        ["sku"] = "Sku",
        ["category"] = "Category",
    };

    private readonly LabDb _db;
    private readonly LabConnectionString _connectionString;

    public ProductsController(LabDb db, LabConnectionString connectionString)
    {
        _db = db;
        _connectionString = connectionString;
    }

    /// <summary>EF Core interpolated SQL: the name becomes a database parameter.</summary>
    [HttpGet("search")]
    public IActionResult Search(string name)
    {
        var products = _db.Products.FromSqlInterpolated($"SELECT * FROM Products WHERE Name = {name}").ToList();
        return Ok(products.Select(ProductView.From));
    }

    /// <summary>ADO.NET with a named parameter.</summary>
    [HttpGet("by-sku/{sku}")]
    public IActionResult BySku(string sku)
    {
        using var connection = _connectionString.OpenConnection();
        using var command = new SqliteCommand("SELECT Id, Sku, Name, Category, Price FROM Products WHERE Sku = @sku", connection);
        command.Parameters.AddWithValue("@sku", sku);
        using var reader = command.ExecuteReader();
        var rows = new List<ProductView>();
        while (reader.Read())
        {
            rows.Add(new ProductView(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), (decimal)reader.GetDouble(4)));
        }
        return Ok(rows);
    }

    /// <summary>Dapper with an anonymous parameter object.</summary>
    [HttpGet("dapper")]
    public IActionResult ByCategory(string category)
    {
        using var connection = _connectionString.OpenConnection();
        var rows = connection
            .Query<ProductRow>("SELECT Id, Sku, Name, Category, Price FROM Products WHERE Category = @category", new { category })
            .Select(r => new ProductView(r.Id, r.Sku, r.Name, r.Category, (decimal)r.Price));
        return Ok(rows.ToList());
    }

    /// <summary>ORDER BY from an allow-list; anything else is refused, never interpolated.</summary>
    [HttpGet]
    public IActionResult List(string sort = "Name")
    {
        if (!SortColumns.TryGetValue(sort, out var column))
        {
            return BadRequest(new { error = "sort must be one of " + string.Join(", ", SortColumns.Keys) });
        }
        var products = column switch
        {
            "Price" => _db.Products.OrderBy(p => p.Price),
            "Sku" => _db.Products.OrderBy(p => p.Sku),
            "Category" => _db.Products.OrderBy(p => p.Category),
            _ => _db.Products.OrderBy(p => p.Name),
        };
        return Ok(products.ToList().Select(ProductView.From));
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
