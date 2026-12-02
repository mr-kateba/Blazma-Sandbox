using Blazma.Storage;

namespace Blazma.App.Tests;

public class DataFolderTests
{
    [Fact]
    public void New_installs_use_the_Nakhla_folder()
    {
        var local = Directory.CreateTempSubdirectory("nakhla-paths").FullName;
        try { Assert.Equal(Path.Combine(local, "Nakhla", "Sandbox"), BlazmaPaths.DefaultRoot(local)); }
        finally { Directory.Delete(local, true); }
    }

    [Fact]
    public void Installs_from_before_the_rename_keep_their_Blazma_folder()
    {
        var local = Directory.CreateTempSubdirectory("nakhla-paths").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(local, "Blazma", "Sandbox"));
            Assert.Equal(Path.Combine(local, "Blazma", "Sandbox"), BlazmaPaths.DefaultRoot(local));
        }
        finally { Directory.Delete(local, true); }
    }
}
