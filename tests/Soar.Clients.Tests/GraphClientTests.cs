using System.Net;
using System.Text.Json.Nodes;
using Soar.Clients.Graph;
using Soar.Clients.Http;
using Soar.Core.Abstractions;

namespace Soar.Clients.Tests;

public class GraphClientTests
{
    private const string Base = "https://graph.microsoft.com/v1.0/";
    private readonly StubHandler _stub = new();

    [Fact]
    public async Task GetUser_reads_fields_and_escapes_the_upn()
    {
        _stub.Respond(HttpStatusCode.OK, """{"id":"u1","userPrincipalName":"a@contoso.com","accountEnabled":true,"displayName":"A"}""");
        var user = await new GraphUserDirectory(_stub.Client(Base)).GetUserAsync("a#b@contoso.com", default);

        Assert.Equal(new DirectoryUser("u1", "a@contoso.com", true, "A"), user);
        Assert.Equal($"{Base}users/a%23b%40contoso.com?$select=id,userPrincipalName,accountEnabled,displayName", _stub.Requests[0].Url);
    }

    [Fact]
    public async Task GetUser_returns_null_on_404()
    {
        _stub.Respond(HttpStatusCode.NotFound, """{"error":{"code":"Request_ResourceNotFound"}}""");
        Assert.Null(await new GraphUserDirectory(_stub.Client(Base)).GetUserAsync("x@contoso.com", default));
    }

    [Fact]
    public async Task Errors_throw_with_status()
    {
        _stub.Respond(HttpStatusCode.Forbidden, """{"error":{"code":"Authorization_RequestDenied"}}""");
        var ex = await Assert.ThrowsAsync<ApiException>(() => new GraphUserDirectory(_stub.Client(Base)).GetUserAsync("x@contoso.com", default));
        Assert.Equal(HttpStatusCode.Forbidden, ex.StatusCode);
        Assert.Contains("Authorization_RequestDenied", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Group_check_uses_transitive_checkMemberGroups()
    {
        _stub.Respond(HttpStatusCode.OK, """{"value":["G1"]}""");
        Assert.True(await new GraphUserDirectory(_stub.Client(Base)).IsMemberOfGroupAsync("u1", "g1", default));
        var (method, url, body) = _stub.Requests[0];
        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal($"{Base}users/u1/checkMemberGroups", url);
        Assert.Equal("g1", (string?)JsonNode.Parse(body!)!["groupIds"]![0]);
    }

    [Fact]
    public async Task Roles_combine_active_and_eligible_and_follow_paging()
    {
        _stub
            .Respond(HttpStatusCode.OK, $$"""{"value":[{"roleTemplateId":"r1"}],"@odata.nextLink":"{{Base}}users/u1/transitiveMemberOf/microsoft.graph.directoryRole?$skiptoken=x"}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"roleTemplateId":"r2"}]}""")
            .Respond(HttpStatusCode.OK, """{"value":[{"principalId":"U1","roleDefinitionId":"r3"},{"principalId":"u1","roleDefinitionId":"r1"},{"principalId":"admins","roleDefinitionId":"r4"},{"principalId":"someone-else","roleDefinitionId":"r5"}]}""")
            .Respond(HttpStatusCode.OK, """{"value":["staff","admins"]}""");

        var roles = await new GraphUserDirectory(_stub.Client(Base)).GetDirectoryRoleTemplateIdsAsync("u1", default);

        // r4 is eligible for a group the user is in. The schedule names the group, never the user.
        Assert.Equal(["r1", "r2", "r3", "r4"], roles.Order());
        Assert.EndsWith("$skiptoken=x", _stub.Requests[1].Url, StringComparison.Ordinal);
        Assert.EndsWith("roleEligibilitySchedules?$select=principalId,roleDefinitionId", Uri.UnescapeDataString(_stub.Requests[2].Url), StringComparison.Ordinal);
        Assert.EndsWith("users/u1/getMemberGroups", _stub.Requests[3].Url, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Roles_without_entra_p2_use_active_roles_only()
    {
        _stub
            .Respond(HttpStatusCode.OK, """{"value":[{"roleTemplateId":"r1"}]}""")
            .Respond(HttpStatusCode.BadRequest, """{"error":{"code":"AadPremiumLicenseRequired","message":"The tenant needs to have Microsoft Entra ID P2 or Microsoft Entra ID Governance license."}}""");

        var roles = await new GraphUserDirectory(_stub.Client(Base)).GetDirectoryRoleTemplateIdsAsync("u1", default);

        Assert.Equal(["r1"], roles);
    }

    [Fact]
    public async Task Other_role_lookup_failures_still_throw()
    {
        _stub
            .Respond(HttpStatusCode.OK, """{"value":[]}""")
            .Respond(HttpStatusCode.BadRequest, """{"error":{"code":"BadRequest","message":"Invalid filter"}}""");

        await Assert.ThrowsAsync<ApiException>(() => new GraphUserDirectory(_stub.Client(Base)).GetDirectoryRoleTemplateIdsAsync("u1", default));
    }

    [Theory]
    [InlineData("https://evil.example/steal")]
    [InlineData("http://graph.microsoft.com/v1.0/users?$skiptoken=x")]
    [InlineData("https://graph.microsoft.com:8443/v1.0/users?$skiptoken=x")]
    [InlineData("not a uri")]
    public async Task NextLink_to_another_origin_or_bad_uri_is_refused(string nextLink)
    {
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{nextLink}}"}""");
        await Assert.ThrowsAsync<ApiException>(() => new GraphUserDirectory(_stub.Client(Base)).GetDirectoryRoleTemplateIdsAsync("u1", default));
    }

    [Fact]
    public async Task NextLink_cycle_is_refused_to_prevent_infinite_paging()
    {
        var self = $"{Base}users/u1/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId";
        _stub.Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{self}}"}""");
        var ex = await Assert.ThrowsAsync<ApiException>(() => new GraphUserDirectory(_stub.Client(Base)).GetDirectoryRoleTemplateIdsAsync("u1", default));
        Assert.Contains("repeated", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Runaway_paging_fails_closed()
    {
        for (var i = 1; i <= 105; i++)
        {
            _stub.Respond(HttpStatusCode.OK, $$"""{"value":[],"@odata.nextLink":"{{Base}}users/u1/transitiveMemberOf/microsoft.graph.directoryRole?$skiptoken=p{{i}}"}""");
        }

        var ex = await Assert.ThrowsAsync<ApiException>(() => new GraphUserDirectory(_stub.Client(Base)).GetDirectoryRoleTemplateIdsAsync("u1", default));
        Assert.Contains("exceeded", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(100, _stub.Requests.Count);
    }

    [Fact]
    public async Task Identity_writes_hit_the_documented_endpoints()
    {
        for (var i = 0; i < 4; i++)
        {
            _stub.Respond(HttpStatusCode.NoContent);
        }

        var client = new GraphIdentityResponseClient(_stub.Client(Base));
        await client.RevokeSignInSessionsAsync("u1", default);
        await client.SetAccountEnabledAsync("u1", false, default);
        await client.ConfirmCompromisedAsync("u1", default);
        await client.DismissRiskAsync("u1", default);

        Assert.Equal(
        [
            "POST users/u1/revokeSignInSessions",
            "PATCH users/u1 {\"accountEnabled\":false}",
            "POST identityProtection/riskyUsers/confirmCompromised {\"userIds\":[\"u1\"]}",
            "POST identityProtection/riskyUsers/dismiss {\"userIds\":[\"u1\"]}",
        ], _stub.Requests.Select(r => $"{r.Method} {r.Url[Base.Length..]}{(r.Body is null ? "" : " " + r.Body)}"));
    }

    [Fact]
    public async Task Email_remediation_body_matches_graph_docs_and_returns_location()
    {
        _stub.Respond(HttpStatusCode.Accepted, null, r => r.Headers.Location = new Uri("https://security.microsoft.com/action-center/history?bulkId=7"));

        var tracking = await new GraphEmailRemediationClient(_stub.Client(Base)).RemediateAsync(
            "73ca4154-58d8-43d0-a890-08dc18c52e6d", ["a@contoso.com", "b@contoso.com"], EmailRemediationAction.SoftDelete, "n", "d", default);

        Assert.Equal("https://security.microsoft.com/action-center/history?bulkId=7", tracking);
        var body = JsonNode.Parse(_stub.Requests[0].Body!)!;
        Assert.Equal($"{Base}security/collaboration/analyzedEmails/remediate", _stub.Requests[0].Url);
        Assert.Equal("softDelete", (string?)body["action"]);
        Assert.Equal("medium", (string?)body["severity"]);
        Assert.False((bool)body["remediateSendersCopy"]!);
        Assert.Equal("b@contoso.com", (string?)body["analyzedEmails"]![1]!["recipientEmailAddress"]);
        Assert.Equal("73ca4154-58d8-43d0-a890-08dc18c52e6d", (string?)body["analyzedEmails"]![1]!["networkMessageId"]);
    }
}
