using System.Net;
using Xunit;

namespace Lab.Tests;

/// <summary>
/// The SQL injection module under the same benign, non-destructive probes SPECTRA's analyzer uses:
/// a boolean pair (1=1 / 1=2), a lone quote, and an identifier the caller should not control.
/// Vulnerable is expected to be injectable; Secure is not; after a fix, Vulnerable must not be either.
/// Nothing here writes, deletes or alters data.
/// </summary>
public sealed class SqlInjectionTests : IClassFixture<Twins>
{
    private readonly Twins _twins;

    public SqlInjectionTests(Twins twins) => _twins = twins;

    private static string Q(string value) => Uri.EscapeDataString(value);

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task EF_FromSqlRaw_boolean_pair(Twin twin)
    {
        var client = _twins.Client(twin);
        var (trueResponse, whenTrue) = await Http.GetProducts(client, $"/api/products/search?name={Q("X' OR '1'='1")}");
        var (falseResponse, whenFalse) = await Http.GetProducts(client, $"/api/products/search?name={Q("X' OR '1'='2")}");

        if (Expectations.For(twin) == Expectation.Injectable)
        {
            Assert.Equal(HttpStatusCode.OK, trueResponse.StatusCode);
            Assert.Equal(5, whenTrue.Count);   // the tautology widened the query to every row
            Assert.Empty(whenFalse);           // the contradiction matched nothing: a clean differential
        }
        else
        {
            Assert.Equal(HttpStatusCode.OK, trueResponse.StatusCode);
            Assert.Equal(HttpStatusCode.OK, falseResponse.StatusCode);
            Assert.Empty(whenTrue);            // the whole string was compared as one name
            Assert.Empty(whenFalse);
        }
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task EF_FromSqlRaw_lone_quote(Twin twin)
    {
        var response = await _twins.Client(twin).GetAsync($"/api/products/search?name={Q("O'Brien")}");
        if (Expectations.For(twin) == Expectation.Injectable)
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode); // the quote broke the statement
        else
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task ADO_NET_command_text_boolean_pair(Twin twin)
    {
        var client = _twins.Client(twin);
        var (_, whenTrue) = await Http.GetProducts(client, $"/api/products/by-sku/{Q("X' OR '1'='1")}");
        var (_, whenFalse) = await Http.GetProducts(client, $"/api/products/by-sku/{Q("X' OR '1'='2")}");
        if (Expectations.For(twin) == Expectation.Injectable)
        {
            Assert.Equal(5, whenTrue.Count);
            Assert.Empty(whenFalse);
        }
        else
        {
            Assert.Empty(whenTrue);
            Assert.Empty(whenFalse);
        }
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Dapper_boolean_pair(Twin twin)
    {
        var client = _twins.Client(twin);
        var (_, whenTrue) = await Http.GetProducts(client, $"/api/products/dapper?category={Q("x' OR '1'='1")}");
        var (_, whenFalse) = await Http.GetProducts(client, $"/api/products/dapper?category={Q("x' OR '1'='2")}");
        if (Expectations.For(twin) == Expectation.Injectable)
        {
            Assert.Equal(5, whenTrue.Count);
            Assert.Empty(whenFalse);
        }
        else
        {
            Assert.Empty(whenTrue);
            Assert.Empty(whenFalse);
        }
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Dynamic_ORDER_BY_accepts_only_known_columns(Twin twin)
    {
        var client = _twins.Client(twin);
        // A direction the API never offered, then a conditional expression that reads other data to choose the order.
        var (direction, byDirection) = await Http.GetProducts(client, $"/api/products?sort={Q("Price DESC")}");
        var (inference, byInference) = await Http.GetProducts(client, $"/api/products?sort={Q("(CASE WHEN (SELECT COUNT(*) FROM Products) = 5 THEN Price ELSE Name END) DESC")}");

        if (Expectations.For(twin) == Expectation.Injectable)
        {
            Assert.Equal(HttpStatusCode.OK, direction.StatusCode);
            Assert.Equal("Monitor", byDirection[0].Name);          // the caller reversed the order
            Assert.Equal(HttpStatusCode.OK, inference.StatusCode);
            Assert.Equal("Monitor", byInference[0].Name);          // and learned that the table holds 5 rows
        }
        else
        {
            Assert.Equal(HttpStatusCode.BadRequest, direction.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, inference.StatusCode);
        }
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Stored_procedure_module_is_static_only_without_SQL_Server(Twin twin)
    {
        // The EXEC concatenation cannot be exercised here; the endpoint says so instead of guessing.
        var response = await _twins.Client(twin).GetAsync($"/api/reports/sales?year={Q("2024; SELECT 1")}");
        Assert.True(response.StatusCode is HttpStatusCode.NotImplemented or HttpStatusCode.BadRequest, response.StatusCode.ToString());
    }
}
