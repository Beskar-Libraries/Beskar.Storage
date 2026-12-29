using System.Net;
using System.Text;

namespace Beskar.Storage.Tests.Support;

internal sealed class StaticXmlHttpHandler(string xml) : HttpMessageHandler
{
   protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
      => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
      {
         Content = new StringContent(xml, Encoding.UTF8, "application/xml")
      });
}
