using SAMP.Cleanup;

namespace SAMP.Tests;

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class CleanupEngineTests
{
    [Theory]
    [InlineData(@"C:\")]
    [InlineData(@"C:")]
    [InlineData(@"C:\Windows")]
    [InlineData(@"C:\Program Files")]
    [InlineData(@"C:\ProgramData")]
    [InlineData(@"C:\Users")]
    [InlineData(@"C:\Temp\SomethingElse")]
    [InlineData("")]
    public void The_cleanup_never_deletes_roots_system_folders_or_folders_that_are_not_samps(string path)
        => Assert.False(CleanupEngine.IsSafeToDelete(path));

    [Theory]
    [InlineData(@"C:\Program Files\SAMP")]
    [InlineData(@"D:\Tools\SAMP")]
    [InlineData(@"C:\ProgramData\SAMP.Anchor")]
    public void Samp_folders_are_allowed(string path)
        => Assert.True(CleanupEngine.IsSafeToDelete(path));

    [Fact]
    public void A_renamed_folder_is_allowed_only_when_it_really_holds_samp()
    {
        var dir = Path.Combine(Path.GetTempPath(), "renamed-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Assert.False(CleanupEngine.IsSafeToDelete(dir));
            File.WriteAllText(Path.Combine(dir, "SAMP.Service.exe"), "x");
            Assert.True(CleanupEngine.IsSafeToDelete(dir));
        }
        finally { Directory.Delete(dir, true); }
    }
}
