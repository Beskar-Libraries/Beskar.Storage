namespace Beskar.Storage.Tests.Support;

internal sealed class TimeoutHttpMessageHandler : HttpMessageHandler
{
   protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
      => Task.FromException<HttpResponseMessage>(new TaskCanceledException("Simulated HTTP client timeout.", new TimeoutException("Timed out.")));
}
