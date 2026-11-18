using System.Net;
using System.Text;

namespace Soar.Clients.Tests;

/// <summary>Records requests and returns scripted responses.</summary>
public sealed class StubHandler : HttpMessageHandler
{
    private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _responses = new();

    public List<(HttpMethod Method, string Url, string? Body)> Requests { get; } = [];

    /// <summary>Content-Length as the client would send it (computed before the body is read). Null means chunked.</summary>
    public List<long?> ContentLengths { get; } = [];

    public StubHandler Respond(HttpStatusCode status, string? json = null, Action<HttpResponseMessage>? configure = null)
    {
        _responses.Enqueue(_ =>
        {
            var response = new HttpResponseMessage(status)
            {
                Content = new StringContent(json ?? "", Encoding.UTF8, "application/json"),
            };
            configure?.Invoke(response);
            return response;
        });
        return this;
    }

    public HttpClient Client(string baseUrl) => new(this) { BaseAddress = new Uri(baseUrl) };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ContentLengths.Add(request.Content?.Headers.ContentLength);
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        Requests.Add((request.Method, request.RequestUri!.ToString(), body));
        if (_responses.Count == 0)
        {
            throw new InvalidOperationException($"No response scripted for {request.Method} {request.RequestUri}");
        }

        var response = _responses.Dequeue()(request);
        response.RequestMessage = request;
        return response;
    }
}
