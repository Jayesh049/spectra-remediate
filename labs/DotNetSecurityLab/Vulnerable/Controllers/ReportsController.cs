// SQL injection module (Vulnerable), SQL Server part: a stored procedure invoked with concatenated EXEC text.
// SQL Server is not part of the lab's default environment: without Lab:SqlServer the action answers 501 and the
// weakness can only be verified statically. With it configured, run against a disposable database only.
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Lab.Vulnerable.Controllers;

[ApiController]
[Route("api/reports")]
public class ReportsController : ControllerBase
{
    private readonly IConfiguration _configuration;

    public ReportsController(IConfiguration configuration) => _configuration = configuration;

    /// <summary>EXEC with the year glued into the command text.</summary>
    [HttpGet("sales")]
    public IActionResult Sales(string year)
    {
        var connectionString = _configuration["Lab:SqlServer"];
        if (string.IsNullOrEmpty(connectionString))
        {
            return StatusCode(StatusCodes.Status501NotImplemented, new { error = "Lab:SqlServer is not configured; this module is verified statically only." });
        }

        using var connection = new SqlConnection(connectionString);
        connection.Open();
        using var command = new SqlCommand("EXEC dbo.GetSalesReport " + year, connection);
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
