using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Xunit;

namespace Spectra.Observer.Tests;

/// <summary>
/// Runs an observed application and a collector on real loopback ports and checks what crosses between them.
/// Every test asserts on the JSON as received, not on in-memory objects, because the wire is what SPECTRA sees.
/// </summary>
public class MiddlewareTests : IAsyncLifetime
{
    private Collector _collector = null!;
    private ObservedApp _app = null!;

    public async Task InitializeAsync()
    {
        _collector = await Collector.StartAsync();
        _app = await ObservedApp.StartAsync(o =>
        {
            o.Enabled = true;
            o.Endpoint = _collector.Url;
            o.ApiToken = "spectra-api-token";
            o.ProjectId = "project-1";
            o.ApplicationId = "lab-vulnerable";
            o.FlushInterval = TimeSpan.FromMilliseconds(100);
            o.HashSalt = "test-salt";
        });
    }

    public async Task DisposeAsync()
    {
        await _app.DisposeAsync();
        await _collector.DisposeAsync();
    }

    [Fact]
    public async Task Controller_route_template_handler_and_bound_parameters_are_reported_without_values()
    {
        var response = await _app.Client.GetAsync("/api/users/17?fields=email,name");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("x-spectra-observed")); // unlike the proxy, the in-process observer adds nothing to the response

        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        Assert.Equal("GET", evt.GetProperty("method").GetString());
        Assert.Equal("/api/users/17", evt.GetProperty("path").GetString());
        Assert.Equal("/api/users/{id:int}", evt.GetProperty("routeTemplate").GetString());
        Assert.Equal("http", evt.GetProperty("scheme").GetString());
        Assert.Equal("127.0.0.1", evt.GetProperty("host").GetString());
        Assert.Equal(new Uri(_app.BaseUrl).Port, evt.GetProperty("port").GetInt32());

        var handler = evt.GetProperty("handler");
        Assert.Equal("Spectra.Observer.Tests.UsersController", handler.GetProperty("className").GetString());
        Assert.Equal("Get", handler.GetProperty("methodName").GetString());

        var parameters = evt.GetProperty("boundParameters").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!, p => p);
        Assert.Equal("path", parameters["id"].GetProperty("location").GetString());
        Assert.Equal("Path", parameters["id"].GetProperty("bindingSource").GetString());
        Assert.Equal("number", parameters["id"].GetProperty("valueKind").GetString());
        Assert.Equal(2, parameters["id"].GetProperty("shape").GetProperty("length").GetInt32());
        Assert.Equal("query", parameters["fields"].GetProperty("location").GetString());
        Assert.Equal("string", parameters["fields"].GetProperty("valueKind").GetString());
        Assert.Equal(10, parameters["fields"].GetProperty("shape").GetProperty("length").GetInt32());

        var raw = _collector.Batches.Single().RawBody;
        Assert.DoesNotContain("email,name", raw);
        Assert.DoesNotContain("fields=", raw);

        var resp = evt.GetProperty("response");
        Assert.Equal(200, resp.GetProperty("statusCode").GetInt32());
        Assert.True(resp.GetProperty("bytes").GetInt64() > 0);
        Assert.StartsWith("application/json", resp.GetProperty("contentType").GetString());
        Assert.True(resp.TryGetProperty("durationMs", out _));
    }

    [Fact]
    public async Task Batch_carries_project_application_and_bearer_token_in_the_api_shape()
    {
        await _app.Client.GetAsync("/api/users/1");
        await _collector.WaitForEventsAsync(1);
        var batch = _collector.Batches.Single();
        Assert.Equal("Bearer spectra-api-token", batch.Authorization);
        Assert.Equal("aspnetcore/1.0", batch.ObserverHeader);
        Assert.Equal("project-1", batch.Json.RootElement.GetProperty("projectId").GetString());
        Assert.Equal("lab-vulnerable", batch.Json.RootElement.GetProperty("applicationId").GetString());
        Assert.Equal(JsonValueKind.Array, batch.Json.RootElement.GetProperty("events").ValueKind);
    }

    [Fact]
    public async Task Json_body_is_summarised_by_kind_and_size_and_secrets_never_leave()
    {
        var response = await _app.Client.PostAsJsonAsync("/api/users", new CreateUser("alice@example.com", "Pa55w0rd!", 31));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        Assert.Equal("POST", evt.GetProperty("method").GetString());
        Assert.Equal("/api/users", evt.GetProperty("routeTemplate").GetString());
        var body = evt.GetProperty("body");
        Assert.Equal("json", body.GetProperty("kind").GetString());
        Assert.True(body.GetProperty("bytes").GetInt64() > 20);
        var parameters = evt.GetProperty("boundParameters").EnumerateArray().ToList();
        var bodyParam = Assert.Single(parameters, p => p.GetProperty("location").GetString() == "body");
        Assert.Equal("body", bodyParam.GetProperty("name").GetString());
        Assert.Equal("Body", bodyParam.GetProperty("bindingSource").GetString());
        Assert.Equal("object", bodyParam.GetProperty("valueKind").GetString());

        var resp = evt.GetProperty("response");
        Assert.Equal(201, resp.GetProperty("statusCode").GetInt32());
        Assert.Equal("/api/users/42?<redacted>", resp.GetProperty("headers").GetProperty("location").GetString());

        var raw = _collector.Batches.Single().RawBody;
        Assert.DoesNotContain("Pa55w0rd", raw);
        Assert.DoesNotContain("alice@example.com", raw);
    }

    [Fact]
    public async Task Authenticated_principal_becomes_scheme_claim_names_and_a_hash()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/users/me");
        request.Headers.Add("x-test-user", "alice");
        request.Headers.Add("Cookie", ".AspNetCore.Session=CfDJ8SessionValue; theme=dark");
        var response = await _app.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        var auth = evt.GetProperty("authentication");
        Assert.True(auth.GetProperty("authenticated").GetBoolean());
        Assert.Equal("cookie", auth.GetProperty("scheme").GetString());
        var claims = auth.GetProperty("claimNames").EnumerateArray().Select(c => c.GetString()).ToList();
        Assert.Contains("nameidentifier", claims);
        Assert.Contains("role", claims);
        Assert.Contains("tenant", claims);
        Assert.Equal(Redactor.Hash("alice", "test-salt"), auth.GetProperty("principalHash").GetString());
        Assert.Equal(Redactor.Hash("CfDJ8SessionValue", "test-salt"), evt.GetProperty("sessionHash").GetString());
        Assert.Equal(new[] { ".AspNetCore.Session", "theme" }, evt.GetProperty("cookieNames").EnumerateArray().Select(c => c.GetString()).ToArray());

        var raw = _collector.Batches.Single().RawBody;
        Assert.DoesNotContain("CfDJ8SessionValue", raw);
        Assert.DoesNotContain("alice", raw);
        Assert.DoesNotContain("admin", raw);
        Assert.Null(evt.GetProperty("headers").GetProperty("cookie").GetString());
    }

    [Fact]
    public async Task Anonymous_request_to_protected_route_is_reported_as_unauthenticated()
    {
        var response = await _app.Client.GetAsync("/api/users/me");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        Assert.False(evt.GetProperty("authentication").GetProperty("authenticated").GetBoolean());
        Assert.Equal("none", evt.GetProperty("authentication").GetProperty("scheme").GetString());
        Assert.Equal(401, evt.GetProperty("response").GetProperty("statusCode").GetInt32());
    }

    [Fact]
    public async Task Bearer_jwt_is_reduced_to_algorithm_claims_and_subject_hash()
    {
        var token = Jwt.Make(new { alg = "RS256" }, new { sub = "user-99", scope = "read", exp = 1_900_000_000 }, "signature");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/users/5");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        await _app.Client.SendAsync(request);

        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        var auth = evt.GetProperty("authentication");
        Assert.Equal("bearer", auth.GetProperty("scheme").GetString());
        Assert.Equal("jwt", auth.GetProperty("tokenType").GetString());
        Assert.Equal("RS256", auth.GetProperty("jwt").GetProperty("alg").GetString());
        Assert.True(auth.GetProperty("jwt").GetProperty("signed").GetBoolean());
        Assert.Equal(Redactor.Hash("user-99", "test-salt"), auth.GetProperty("principalHash").GetString());
        Assert.Equal(new[] { "exp", "scope", "sub" }, auth.GetProperty("claimNames").EnumerateArray().Select(c => c.GetString()).ToArray());
        Assert.False(auth.GetProperty("authenticated").GetBoolean()); // the app has no bearer handler: the token was presented, not accepted
        Assert.DoesNotContain(token, _collector.Batches.Single().RawBody);
        Assert.DoesNotContain("user-99", _collector.Batches.Single().RawBody);
    }

    [Fact]
    public async Task Multipart_upload_reports_field_and_file_facts_not_content()
    {
        using var content = new MultipartFormDataContent();
        content.Add(new StringContent("holiday photo"), "caption");
        content.Add(new ByteArrayContent(Encoding.UTF8.GetBytes("FILE-CONTENT-SECRET-BYTES")) { Headers = { ContentType = new MediaTypeHeaderValue("image/png") } }, "file", "me.png");
        var response = await _app.Client.PostAsync("/api/users/3/avatar", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        var body = evt.GetProperty("body");
        Assert.Equal("multipart", body.GetProperty("kind").GetString());
        Assert.Equal(new[] { "caption" }, body.GetProperty("fieldNames").EnumerateArray().Select(f => f.GetString()).ToArray());
        var file = body.GetProperty("files").EnumerateArray().Single();
        Assert.Equal("file", file.GetProperty("fieldName").GetString());
        Assert.Equal("me.png", file.GetProperty("fileName").GetString());
        Assert.Equal("image/png", file.GetProperty("contentType").GetString());
        Assert.Equal(25, file.GetProperty("bytes").GetInt64());

        var parameters = evt.GetProperty("boundParameters").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!, p => p);
        Assert.Equal("form", parameters["caption"].GetProperty("location").GetString());
        Assert.Equal(13, parameters["caption"].GetProperty("shape").GetProperty("length").GetInt32());
        Assert.Equal("file", parameters["file"].GetProperty("location").GetString());
        Assert.Equal("file", parameters["file"].GetProperty("valueKind").GetString());
        Assert.Equal("path", parameters["id"].GetProperty("location").GetString());

        var raw = _collector.Batches.Single().RawBody;
        Assert.DoesNotContain("holiday photo", raw);
        Assert.DoesNotContain("SECRET-BYTES", raw);
    }

    [Fact]
    public async Task Custom_headers_are_inputs_by_name_and_shape_only()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/users/search?term=widgets");
        request.Headers.Add("x-search-mode", "fuzzy");
        request.Headers.Add("x-tenant-hint", "acme-corp");
        await _app.Client.SendAsync(request);

        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        var parameters = evt.GetProperty("boundParameters").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!, p => p);
        Assert.Equal("header", parameters["x-search-mode"].GetProperty("location").GetString());
        Assert.Equal("Header", parameters["x-search-mode"].GetProperty("bindingSource").GetString());
        Assert.Equal(5, parameters["x-search-mode"].GetProperty("shape").GetProperty("length").GetInt32());
        Assert.Equal("header", parameters["x-tenant-hint"].GetProperty("location").GetString());
        Assert.Equal("query", parameters["term"].GetProperty("location").GetString());
        Assert.False(parameters.ContainsKey("host"));
        Assert.False(parameters.ContainsKey("user-agent"));
        var raw = _collector.Batches.Single().RawBody;
        Assert.DoesNotContain("fuzzy", raw);
        Assert.DoesNotContain("acme-corp", raw);
        Assert.DoesNotContain("widgets", raw);
    }

    [Fact]
    public async Task Minimal_api_endpoints_are_observed_with_their_pattern()
    {
        await _app.Client.GetAsync("/minimal/alice?count=3");
        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        Assert.Equal("/minimal/{name}", evt.GetProperty("routeTemplate").GetString());
        var parameters = evt.GetProperty("boundParameters").EnumerateArray().ToDictionary(p => p.GetProperty("name").GetString()!, p => p);
        Assert.Equal("path", parameters["name"].GetProperty("location").GetString());
        Assert.Equal("query", parameters["count"].GetProperty("location").GetString());
        Assert.Equal("number", parameters["count"].GetProperty("valueKind").GetString());
        Assert.True(evt.GetProperty("handler").TryGetProperty("displayName", out _));
    }

    [Fact]
    public async Task Excluded_paths_and_unmatched_routes_behave_as_configured()
    {
        var health = await _app.Client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        var missing = await _app.Client.GetAsync("/nothing/here");
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);

        var events = await _collector.WaitForEventsAsync(1);
        Assert.Single(events);
        Assert.Equal("/nothing/here", events[0].GetProperty("path").GetString());
        Assert.False(events[0].TryGetProperty("routeTemplate", out _)); // no match, no template: the API infers one
        Assert.Equal(404, events[0].GetProperty("response").GetProperty("statusCode").GetInt32());
        await Task.Delay(300);
        Assert.DoesNotContain(_collector.Events(), e => e.GetProperty("path").GetString() == "/health");
    }

    [Fact]
    public async Task A_failing_action_is_still_observed_and_the_failure_still_reaches_the_client()
    {
        var response = await _app.Client.GetAsync("/api/users/boom");
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        Assert.Equal("/api/users/boom", evt.GetProperty("routeTemplate").GetString());
        Assert.Equal(500, evt.GetProperty("response").GetProperty("statusCode").GetInt32());
    }

    /// <summary>The key set the API's normaliser reads (apps/api/src/traffic/normalizer.ts, ObserverEvent). Changing either side must change this test.</summary>
    [Fact]
    public async Task Wire_shape_matches_the_api_contract()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/users/2?fields=a");
        request.Headers.Add("Cookie", ".AspNetCore.Session=s1");
        await _app.Client.SendAsync(request);
        var evt = (await _collector.WaitForEventsAsync(1)).Single();

        var allowed = new HashSet<string> { "observedAt", "method", "scheme", "host", "port", "path", "query", "routeTemplate", "handler", "headers", "cookieNames", "contentType", "body", "boundParameters", "authentication", "sessionHash", "clientHash", "response" };
        var keys = evt.EnumerateObject().Select(p => p.Name).ToList();
        Assert.Empty(keys.Except(allowed));
        Assert.Superset(new HashSet<string> { "observedAt", "method", "scheme", "host", "port", "path", "routeTemplate", "handler", "headers", "cookieNames", "body", "boundParameters", "authentication", "sessionHash", "response" }, keys.ToHashSet());
        Assert.DoesNotContain("query", keys); // the raw query string carries values; parameters are reported by name and shape instead

        Assert.Empty(evt.GetProperty("handler").EnumerateObject().Select(p => p.Name).Except(new[] { "className", "methodName", "displayName" }));
        Assert.Empty(evt.GetProperty("body").EnumerateObject().Select(p => p.Name).Except(new[] { "kind", "bytes", "fieldNames", "files" }));
        Assert.Empty(evt.GetProperty("authentication").EnumerateObject().Select(p => p.Name).Except(new[] { "scheme", "authenticated", "principalHash", "claimNames", "tokenType", "jwt" }));
        Assert.Empty(evt.GetProperty("response").EnumerateObject().Select(p => p.Name).Except(new[] { "statusCode", "headers", "contentType", "bytes", "durationMs", "redirectLocation" }));
        foreach (var p in evt.GetProperty("boundParameters").EnumerateArray())
            Assert.Empty(p.EnumerateObject().Select(x => x.Name).Except(new[] { "name", "bindingSource", "location", "valueKind", "shape" }));
        Assert.All(evt.GetProperty("headers").EnumerateObject(), h => Assert.Equal(h.Name, h.Name.ToLowerInvariant()));
        Assert.Matches("^[0-9a-f]{32}$", evt.GetProperty("sessionHash").GetString());
        Assert.Equal("cookie", evt.GetProperty("authentication").GetProperty("scheme").GetString()); // a session cookie was presented; the app did not accept it
        Assert.False(evt.GetProperty("authentication").GetProperty("authenticated").GetBoolean());
    }

    [Fact]
    public async Task Response_body_reaches_the_client_unchanged()
    {
        var response = await _app.Client.GetAsync("/api/users/8?fields=x");
        var text = await response.Content.ReadAsStringAsync();
        Assert.Equal("{\"id\":8,\"fields\":\"x\"}", text);
        var evt = (await _collector.WaitForEventsAsync(1)).Single();
        Assert.Equal(Encoding.UTF8.GetByteCount(text), evt.GetProperty("response").GetProperty("bytes").GetInt64());
    }
}

public class DisabledAndUnreachableTests
{
    [Fact]
    public async Task Disabled_observer_sends_nothing()
    {
        await using var collector = await Collector.StartAsync();
        await using var app = await ObservedApp.StartAsync(o =>
        {
            o.Enabled = false;
            o.Endpoint = collector.Url;
            o.ProjectId = "p";
            o.FlushInterval = TimeSpan.FromMilliseconds(50);
        });
        var response = await app.Client.GetAsync("/api/users/1");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await Task.Delay(400);
        Assert.Empty(collector.Batches);
    }

    [Fact]
    public async Task Unreachable_spectra_never_slows_or_breaks_the_application()
    {
        await using var app = await ObservedApp.StartAsync(o =>
        {
            o.Enabled = true;
            o.Endpoint = "http://127.0.0.1:9/traffic/events"; // discard port: connection refused
            o.ProjectId = "p";
            o.FlushInterval = TimeSpan.FromMilliseconds(50);
            o.Timeout = TimeSpan.FromMilliseconds(500);
        });
        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 20; i++)
        {
            var response = await app.Client.GetAsync($"/api/users/{i}");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        watch.Stop();
        Assert.True(watch.ElapsedMilliseconds < 5000, $"20 requests took {watch.ElapsedMilliseconds} ms");
    }

    [Fact]
    public async Task Missing_project_id_drops_events_instead_of_posting_garbage()
    {
        await using var collector = await Collector.StartAsync();
        await using var app = await ObservedApp.StartAsync(o =>
        {
            o.Enabled = true;
            o.Endpoint = collector.Url;
            o.ProjectId = "";
            o.FlushInterval = TimeSpan.FromMilliseconds(50);
        });
        await app.Client.GetAsync("/api/users/1");
        await Task.Delay(400);
        Assert.Empty(collector.Batches);
    }
}
