namespace Blazma.Storage;

/// <summary>
/// Where Nakhla Sandbox keeps its data. Everything stays under one per-user folder; nothing is
/// written next to the executable and nothing is uploaded.
/// </summary>
public sealed class BlazmaPaths
{
    public BlazmaPaths(string? root = null)
    {
        Root = root ?? DefaultRoot(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.Create));
    }

    /// <summary>
    /// %LocalAppData%\Nakhla\Sandbox for new installs. Installs from before the rename keep
    /// using %LocalAppData%\Blazma\Sandbox (history, settings, saved keys), so nothing is moved.
    /// </summary>
    public static string DefaultRoot(string localAppData)
    {
        var legacy = Path.Combine(localAppData, "Blazma", "Sandbox");
        return Directory.Exists(legacy) ? legacy : Path.Combine(localAppData, "Nakhla", "Sandbox");
    }

    public string Root { get; }
    public string Database => Path.Combine(Root, "blazma-sandbox.db");
    public string Settings => Path.Combine(Root, "settings.json");
    public string Logs => Path.Combine(Root, "logs");
    public string Rules => Path.Combine(Root, "rules");
    public string Work => Path.Combine(Root, "work");
    public string Exports => Path.Combine(Root, "exports");
    public string Yara => Path.Combine(Root, "yara");

    /// <summary>Per-analysis artifacts (screenshots, dropped files, memory, capture). Deleted with the analysis.</summary>
    public string Artifacts => Path.Combine(Root, "artifacts");

    public string ArtifactsFor(Guid analysisId) => Path.Combine(Artifacts, analysisId.ToString("N"));

    public void EnsureCreated()
    {
        foreach (var dir in new[] { Root, Logs, Rules, Work, Exports, Yara, Artifacts }) Directory.CreateDirectory(dir);
    }
}
