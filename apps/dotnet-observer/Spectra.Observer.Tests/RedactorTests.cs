using System.Text;
using System.Text.Json;
using Xunit;

namespace Spectra.Observer.Tests;

public class RedactorTests
{
    [Fact]
    public void Credential_headers_lose_their_value_and_safe_headers_keep_it()
    {
        var headers = Redactor.Headers(new[]
        {
            KeyValuePair.Create("Authorization", (IEnumerable<string>)new[] { "Bearer secret-token" }),
            KeyValuePair.Create("Cookie", (IEnumerable<string>)new[] { "session=abc" }),
            KeyValuePair.Create("X-Api-Key", (IEnumerable<string>)new[] { "k-123" }),
            KeyValuePair.Create("Content-Type", (IEnumerable<string>)new[] { "application/json" }),
            KeyValuePair.Create("X-Custom-Trace", (IEnumerable<string>)new[] { "trace-value" }),
            KeyValuePair.Create("Location", (IEnumerable<string>)new[] { "/reset?token=abc" }),
        });

        Assert.Null(headers["authorization"]);
        Assert.Null(headers["cookie"]);
        Assert.Null(headers["x-api-key"]);
        Assert.Equal("application/json", headers["content-type"]);
        Assert.Null(headers["x-custom-trace"]);
        Assert.Equal("/reset?<redacted>", headers["location"]);
        Assert.DoesNotContain("secret-token", JsonSerializer.Serialize(headers));
    }

    [Fact]
    public void Hash_is_keyed_stable_and_not_the_value()
    {
        var a = Redactor.Hash("session-value", "salt");
        var b = Redactor.Hash("session-value", "salt");
        var c = Redactor.Hash("session-value", "other-salt");
        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
        Assert.Matches("^[0-9a-f]{32}$", a);
        Assert.DoesNotContain("session", a);
    }

    [Fact]
    public void Shape_keeps_only_length_and_character_classes()
    {
        var shape = Redactor.ShapeOf("1' OR '1'='1");
        Assert.Equal(12, shape.Length);
        Assert.True(shape.Digits);
        Assert.True(shape.Letters);
        Assert.True(shape.Symbols);
        var numeric = Redactor.ShapeOf("42");
        Assert.False(numeric.Letters);
        Assert.False(numeric.Symbols);
    }

    [Fact]
    public void Jwt_yields_algorithm_claim_names_and_expiry_but_never_the_token()
    {
        var token = Jwt.Make(new { alg = "HS256", typ = "JWT" }, new { sub = "user-7", role = "admin", exp = 1_900_000_000 }, "sig");
        var inspected = Redactor.InspectJwt(token);
        Assert.NotNull(inspected);
        Assert.Equal("HS256", inspected!.Value.Jwt.Alg);
        Assert.True(inspected.Value.Jwt.Signed);
        Assert.Equal(new[] { "exp", "role", "sub" }, inspected.Value.ClaimNames);
        Assert.Equal("user-7", inspected.Value.Subject);
        Assert.StartsWith("2030-", inspected.Value.Jwt.ExpiresAt);

        var unsigned = Jwt.Make(new { alg = "none" }, new { sub = "x" }, "");
        Assert.False(Redactor.InspectJwt(unsigned)!.Value.Jwt.Signed);
        Assert.Null(Redactor.InspectJwt("opaque-token"));
        Assert.Null(Redactor.InspectJwt("a.b.c"));
    }

    [Theory]
    [InlineData(".AspNetCore.Session", true)]
    [InlineData("ASP.NET_SessionId", true)]
    [InlineData(".AspNetCore.Identity.Application", true)]
    [InlineData("access_token", true)]
    [InlineData("theme", false)]
    [InlineData("_ga", false)]
    public void Session_cookies_are_recognised(string name, bool expected) => Assert.Equal(expected, Redactor.IsSessionCookie(name));

    [Theory]
    [InlineData("application/json; charset=utf-8", 10, "json")]
    [InlineData("application/x-www-form-urlencoded", 10, "form")]
    [InlineData("multipart/form-data; boundary=x", 10, "multipart")]
    [InlineData("text/xml", 10, "xml")]
    [InlineData("text/plain", 10, "text")]
    [InlineData("application/octet-stream", 10, "binary")]
    [InlineData(null, 0, "none")]
    public void Body_kind_follows_the_content_type(string? contentType, long bytes, string expected) => Assert.Equal(expected, Redactor.BodyKind(contentType, bytes));

    [Fact]
    public void Claim_types_are_reduced_to_their_short_name()
    {
        Assert.Equal("nameidentifier", Redactor.ShortClaimName("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"));
        Assert.Equal("tenant", Redactor.ShortClaimName("tenant"));
    }
}

internal static class Jwt
{
    public static string Make(object header, object payload, string signature)
    {
        static string Encode(object o) => Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(o))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{Encode(header)}.{Encode(payload)}.{signature}";
    }
}
