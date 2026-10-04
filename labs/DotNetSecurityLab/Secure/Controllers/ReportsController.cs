// SQL injection module (Secure), SQL Server part: the stored procedure is called as one, with a typed parameter.
using System.Data;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Lab.Secure.Controllers;

[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    private readonly IConfiguration _configuration;

    public ReportsController(IConfiguration configuration) => _configuration = configuration;

    [HttpGet("sales")]
    public IActionResult Sales(int year)
    {
        var connectionString = _configuration["Lab:SqlServer"];
        if (string.IsNullOrEmpty(connectionString))
        {
            return StatusCode(StatusCodes.Status501NotImplemented, new { error = "Lab:SqlServer is not configured; this module is verified statically only." });
        }

        using var connection = new SqlConnection(connectionString);
        connection.Open();
        using var command = new SqlCommand("dbo.GetSalesReport", connection) { CommandType = CommandType.StoredProcedure };
        command.Parameters.Add("@Year", SqlDbType.Int).Value = year;
        using var reader = command.ExecuteReader();
        var rows = new List<Dictionary<string, object?>>();
        while (reader.Read())
        {
            var row = new Dictionary<string, object?>();
            for (var i = 0; i < reader.FieldCount; i++) row[reader.GetName(i)] = reader.IsDBNull(i) ? null : reader.GetValue(i);
            rows.Add(row);
        }
        return Ok(rows);
    }
}
