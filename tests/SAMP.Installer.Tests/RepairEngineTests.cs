using System.IO.Compression;
using SAMP.Repair;

namespace SAMP.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class RepairEngineTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "samp-repair-test-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _said = new();

    public RepairEngineTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private string MakeZip(params (string Name, string Text)[] files)
    {
        var path = Path.Combine(_dir, "payload.zip");
        using var z = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (n, t) in files)
            using (var w = new StreamWriter(z.CreateEntry(n).Open())) w.Write(t);
        return path;
    }

    [Fact]
    public void Missing_files_are_put_back_and_existing_ones_are_never_overwritten()
    {
        var app = Path.Combine(_dir, "app");
        Directory.CreateDirectory(app);
        File.WriteAllText(Path.Combine(app, "keep.dll"), "mine");
        var zip = MakeZip(("keep.dll", "from package"), ("gone.dll", "restored"), ("sub/deep.txt", "nested"));

        var restored = new RepairEngine(_said.Add).Restore(zip, app);

        Assert.Equal(2, restored);
        Assert.Equal("mine", File.ReadAllText(Path.Combine(app, "keep.dll")));          // untouched
        Assert.Equal("restored", File.ReadAllText(Path.Combine(app, "gone.dll")));
        Assert.Equal("nested", File.ReadAllText(Path.Combine(app, "sub", "deep.txt")));
    }

    [Fact]
    public void An_entry_that_tries_to_leave_the_install_folder_is_ignored()
    {
        var app = Path.Combine(_dir, "app");
        var zip = MakeZip(("..\\escaped.txt", "bad"), ("ok.txt", "fine"));

        new RepairEngine(_said.Add).Restore(zip, app);

        Assert.False(File.Exists(Path.Combine(_dir, "escaped.txt")));
        Assert.True(File.Exists(Path.Combine(app, "ok.txt")));
    }

    [Fact]
    public void The_payload_is_found_beside_the_program_or_by_explicit_path()
    {
        var zip = MakeZip(("a.txt", "x"));
        Assert.Equal(zip, RepairEngine.FindPayload(zip));
        Assert.Null(RepairEngine.FindPayload(Path.Combine(_dir, "nope.zip")) is { } p && p.StartsWith(_dir) ? p : null);
    }

    [Fact]
    public void The_service_set_matches_the_installer()
    {
        var iss = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "SAMP.iss"));
        foreach (var s in RepairEngine.Services)
        {
            Assert.Contains($"{s.Name} = '{s.Name}'".Replace(s.Name + " = ", ""), iss);   // the service name is the one the installer registers
            Assert.Contains(s.Exe, iss);
            Assert.Contains(s.Display, iss);
        }
        Assert.Contains(RepairEngine.AppId.Trim('{', '}'), iss);
    }
}
