using System;
using System.IO;

namespace ShieldTrace.AgentService;

class Program
{
    static void Main(string[] args)
    {
        string downloadsPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Downloads"
        );
        Directory.CreateDirectory(downloadsPath);

        using var watcher = new FileSystemWatcher(downloadsPath)
        {
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
            EnableRaisingEvents = true
        };

        watcher.Created += (sender, e) =>
        {
            try
            {
                var (isInfected, sha256, reason) = FileScanner.ScanFile(e.FullPath);
                string action = isInfected ? "BLOCKED" : "ALLOWED";
                Console.WriteLine($"[{action}] {e.Name} | SHA256={sha256} | Reason={reason}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ERROR] {e.Name}: {ex.Message}");
            }
        };

        Console.WriteLine($"SHIELDTRACE AI Windows Agent watching: {downloadsPath}");
        Console.WriteLine("Press Enter to exit...");
        Console.ReadLine();
    }
}
