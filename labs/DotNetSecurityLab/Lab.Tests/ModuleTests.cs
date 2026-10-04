using System.Net;
using System.Net.Http.Json;
using System.Text;
using Xunit;

namespace Lab.Tests;

public sealed class ModuleTests : IClassFixture<Twins>
{
    private readonly Twins _twins;
    public ModuleTests(Twins twins) => _twins = twins;

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Xss_preview_encodes_or_reflects(Twin twin)
    {
        var payload = "<script>alert(1)</script>";
        var response = await _twins.Client(twin).GetAsync($"/api/comments/preview?q={Uri.EscapeDataString(payload)}");
        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        if (Expectations.For(twin) == Expectation.Injectable)
            Assert.Contains(payload, body);
        else
            Assert.DoesNotContain("<script>", body);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Idor_order_by_id(Twin twin)
    {
        var client = _twins.Client(twin);
        if (twin == Twin.Secure)
        {
            var login = await client.PostAsync("/api/accounts/login?user=alice&password=correct-horse", null);
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        }
        var own = await client.GetAsync("/api/orders/1");
        var other = await client.GetAsync("/api/orders/2");
        if (Expectations.For(twin) == Expectation.Injectable)
        {
            Assert.Equal(HttpStatusCode.OK, own.StatusCode);
            Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        }
        else
        {
            Assert.Equal(HttpStatusCode.OK, own.StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, other.StatusCode);
        }
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Orders_post_without_a_session(Twin twin)
    {
        var client = _twins.Client(twin);
        var response = await client.PostAsJsonAsync("/api/orders", new { item = "Cable", total = 4.5, ownerId = 2, id = 99 });
        if (Expectations.For(twin) == Expectation.Injectable)
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        else
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Ssrf_refuses_or_fetches_loopback(Twin twin)
    {
        var response = await _twins.Client(twin).GetAsync("/api/preview?url=" + Uri.EscapeDataString("http://127.0.0.1/secret"));
        if (Expectations.For(twin) == Expectation.Injectable)
            Assert.True(response.StatusCode is HttpStatusCode.OK or HttpStatusCode.InternalServerError, response.StatusCode.ToString());
        else
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData(Twin.Vulnerable)]
    [InlineData(Twin.Secure)]
    public async Task Upload_uses_client_name_or_generated_name(Twin twin)
    {
        var client = _twins.Client(twin);
        if (twin == Twin.Secure)
        {
            var login = await client.PostAsync("/api/accounts/login?user=alice&password=correct-horse", null);
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        }
        var bytes = new ByteArrayContent(Encoding.UTF8.GetBytes("hello"));
        bytes.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("text/plain");
        using var content = new MultipartFormDataContent();
        content.Add(bytes, "file", "note.txt");
        var response = await client.PostAsync("/api/files", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadAsStringAsync();
        if (Expectations.For(twin) == Expectation.Injectable)
            Assert.Contains("note.txt", json);
        else
            Assert.DoesNotContain("note.txt", json);
    }
}
