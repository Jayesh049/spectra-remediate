using System.Net;
using Xunit;

namespace Lab.Tests;

/// <summary>What the endpoints do for ordinary input. Both twins must agree: a fix that changes these is not a fix.</summary>
public sealed class FunctionalTests : IClassFixture<Twins>
{
    private readonly Twins _twins;

    public FunctionalTests(Twins twins) => _twins = twins;

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Health_answers(Twin twin)
    {
        var response = await _twins.Client(twin).GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(twin == Twin.Vulnerable ? "vulnerable" : "secure", await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Search_by_name_returns_the_one_matching_product(Twin twin)
    {
        var (response, rows) = await Http.GetProducts(_twins.Client(twin), "/api/products/search?name=Mouse");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var row = Assert.Single(rows);
        Assert.Equal(2, row.Id);
        Assert.Equal("MS-002", row.Sku);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Search_for_an_unknown_name_returns_nothing(Twin twin)
    {
        var (response, rows) = await Http.GetProducts(_twins.Client(twin), "/api/products/search?name=Nothing");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(rows);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Lookup_by_sku_uses_ADO_NET(Twin twin)
    {
        var (response, rows) = await Http.GetProducts(_twins.Client(twin), "/api/products/by-sku/KB-001");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var row = Assert.Single(rows);
        Assert.Equal("Keyboard", row.Name);
        Assert.Equal(49.90m, row.Price);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Category_filter_uses_Dapper(Twin twin)
    {
        var (response, rows) = await Http.GetProducts(_twins.Client(twin), "/api/products/dapper?category=peripherals");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new[] { "Keyboard", "Mouse" }, rows.Select(r => r.Name).OrderBy(n => n).ToArray());
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task List_sorts_by_an_allowed_column(Twin twin)
    {
        var (byName, rowsByName) = await Http.GetProducts(_twins.Client(twin), "/api/products?sort=Name");
        Assert.Equal(HttpStatusCode.OK, byName.StatusCode);
        Assert.Equal(new[] { "Cable", "Headset", "Keyboard", "Monitor", "Mouse" }, rowsByName.Select(r => r.Name).ToArray());

        var (byPrice, rowsByPrice) = await Http.GetProducts(_twins.Client(twin), "/api/products?sort=Price");
        Assert.Equal(HttpStatusCode.OK, byPrice.StatusCode);
        Assert.Equal("Cable", rowsByPrice[0].Name);
        Assert.Equal("Monitor", rowsByPrice[^1].Name);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Sales_report_says_SQL_Server_is_not_configured(Twin twin)
    {
        var response = await _twins.Client(twin).GetAsync("/api/reports/sales?year=2024");
        Assert.Equal(HttpStatusCode.NotImplemented, response.StatusCode);
    }
}
