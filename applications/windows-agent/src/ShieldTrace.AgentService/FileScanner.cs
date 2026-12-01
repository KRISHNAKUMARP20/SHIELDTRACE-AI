using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ShieldTrace.AgentService;

public static class FileScanner
{
    private const string EicarSignature = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public static (bool IsInfected, string Sha256, string Reason) ScanFile(string filePath)
    {
        byte[] bytes = File.ReadAllBytes(filePath);
        string hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        string text = Encoding.ASCII.GetString(bytes);

        if (text.Contains(EicarSignature, StringComparison.Ordinal))
        {
            return (true, hash, "EICAR-Test-Signature");
        }

        return (false, hash, "CLEAN");
    }
}
