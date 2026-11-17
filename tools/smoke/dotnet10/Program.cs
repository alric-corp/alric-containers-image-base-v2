using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

var lines = File.ReadAllLines("/proc/self/status");
bool Identity(string name) => lines.Single(line => line.StartsWith(name + ":"))
    .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Skip(1).All(id => id == "10000");
var arch = RuntimeInformation.ProcessArchitecture;
var result = new[] { 1, 2, 3, 4, 5 }.Sum(number => number * number);
if (!OperatingSystem.IsLinux() || Environment.Version.Major != 10
    || (arch != Architecture.Arm64 && arch != Architecture.X64)
    || !Identity("Uid") || !Identity("Gid") || result != 55)
    throw new InvalidOperationException("unexpected runtime, platform, identity or result");
using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
store.Open(OpenFlags.ReadOnly);
if (store.Certificates.Count == 0) throw new InvalidOperationException("empty root store");
Console.WriteLine(JsonSerializer.Serialize(new {
    status = "ok", result, dotnet_version = Environment.Version.ToString(),
    platform = "linux/" + arch.ToString().ToLowerInvariant(), uid = 10000, gid = 10000,
    trust_store_entries = store.Certificates.Count
}));
