// Fixtures for aise.generic.tls.verification-disabled and aise.generic.crypto.weak-password-hash in C#.
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;

public class TlsHash
{
    public void Configure()
    {
        // ruleid: aise.generic.tls.verification-disabled
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;

        var handler = new HttpClientHandler
        {
            // ruleid: aise.generic.tls.verification-disabled
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
        };
    }

    public byte[] Hash(string password)
    {
        // ruleid: aise.generic.crypto.weak-password-hash
        return MD5.HashData(Encoding.UTF8.GetBytes(password));
    }

    public byte[] Checksum(byte[] content)
    {
        // ok: aise.generic.crypto.weak-password-hash
        // ruleid: aise.generic.crypto.weak-hash (any MD5 or SHA-1, at low severity; see the weak-hash fixtures)
        return MD5.HashData(content);
    }
}
