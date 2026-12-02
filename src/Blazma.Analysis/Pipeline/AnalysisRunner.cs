using System.Threading.Channels;
using Blazma.Analysis.Engine;
using Blazma.Core.Abstractions;
using Blazma.Core.Analysis;
using Blazma.Core.Events;
using Blazma.Core.Findings;
using Blazma.Core.Samples;
using Blazma.Core.Snapshots;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Blazma.Analysis.Pipeline;

public sealed record AnalysisRequest
{
    public required string SamplePath { get; init; }
    public required StaticReport Static { get; init; }
    public required AnalysisOptions Options { get; init; }
    public required EngineSettings EngineSettings { get; init; }
    public int MaxEvents { get; init; } = 250_000;

    /// <summary>
    /// Root for artifacts (screenshots, dropped files, memory, captures); each analysis gets
    /// <c>&lt;root&gt;/&lt;analysis id&gt;</c>. Null: artifacts are not collected.
    /// </summary>
    public string? ArtifactsRoot { get; init; }

    /// <summary>Analyzes dropped files and memory regions (out of process in the app). Null: they are stored but not analyzed.</summary>
    public IArtifactInspector? Inspector { get; init; }

    /// <summary>Hash reputation gathered before the run (only from providers the user enabled).</summary>
    public IReadOnlyList<ReputationResult> Reputation { get; init; } = [];

    /// <summary>Lets the UI extend or finish the run while it is analyzing.</summary>
    public AnalysisControl? Control { get; init; }

    /// <summary>Opt-in: looks up the contacted domains' current addresses from this computer once the analysis is over.</summary>
    public IHostDomainResolver? HostResolver { get; init; }
}

/// <summary>
/// The live controls of one run, handed to the UI before the run starts. Calls are ignored
/// when the provider cannot extend or finish early, or when no run is active.
/// </summary>
public sealed class AnalysisControl
{
    private IInteractiveSession? _session;

    public bool IsAvailable => Volatile.Read(ref _session) is not null;

    internal void Attach(IInteractiveSession? session) => Volatile.Write(ref _session, session);

    public Task ExtendAsync(TimeSpan extra, CancellationToken cancellationToken = default) =>
        Volatile.Read(ref _session)?.ExtendAsync(extra, cancellationToken) ?? Task.CompletedTask;

    public Task FinishNowAsync(CancellationToken cancellationToken = default) =>
        Volatile.Read(ref _session)?.FinishNowAsync(cancellationToken) ?? Task.CompletedTask;
}

/// <summary>A progress update for the live screen. Sent on every stage change and periodically while analyzing.</summary>
public sealed record AnalysisProgress
{
    public required Guid AnalysisId { get; init; }
    public required AnalysisStage Stage { get; init; }
    public TimeSpan Elapsed { get; init; }
    public int EventCount { get; init; }
    public int ProcessCount { get; init; }
    public int ConnectionCount { get; init; }
    public int? LiveScore { get; init; }
    public Verdict? LiveVerdict { get; init; }
    public string? Message { get; init; }
    public bool MonitoringInterrupted { get; init; }

    /// <summary>The newest screenshot of the sandbox desktop (a PNG written by the host), if any.</summary>
    public string? LatestScreenshot { get; init; }

    public bool CanControl { get; init; }
}

/// <summary>Raised when an analysis cannot continue. Carries a user-facing reason and diagnostics.</summary>
public sealed class AnalysisFailedException(string reason, Exception? inner = null) : Exception(reason, inner)
{
    public string Reason { get; } = reason;
}

/// <summary>
/// Drives one analysis through the state machine: provider session stages, live event
/// streaming, the analysis engine and storage. The environment is always shut down, on
/// success, failure and cancellation alike.
/// </summary>
public sealed class AnalysisRunner(AnalysisEngine engine, IAnalysisRepository repository, TimeProvider time, ILogger<AnalysisRunner>? logger = null)
{
    /// <summary>
    /// The first Blazma method in the exception's stack, e.g. " · WindowsSandboxSession.TransferSampleAsync",
    /// so a user's screenshot of a failure says where it happened without opening the logs.
    /// </summary>
    internal static string Where(Exception ex)
    {
        foreach (var raw in (ex.StackTrace ?? string.Empty).Split('\n'))
        {
            var line = raw.Trim();
            var at = line.IndexOf("Blazma.", StringComparison.Ordinal);
            if (!line.StartsWith("at ", StringComparison.Ordinal) || at < 0) continue;
            var end = line.IndexOf('(', at);
            var full = end > at ? line[at..end] : line[at..];
            // "Blazma.Sandbox.X.WindowsSandboxSession.<TransferSampleAsync>d__12.MoveNext" -> "WindowsSandboxSession.TransferSampleAsync"
            var parts = full.Split('.');
            var method = parts.FirstOrDefault(p => p.StartsWith('<') && p.Contains('>'))?.Split('>')[0].TrimStart('<');
            var type = method is null ? parts[^2] : parts[Array.FindIndex(parts, p => p.StartsWith('<')) - 1];
            return $" · {type}.{method ?? parts[^1]}";
        }
        return string.Empty;
    }

    private readonly ILogger _logger = logger ?? NullLogger<AnalysisRunner>.Instance;
    private static readonly TimeSpan LiveScoreInterval = TimeSpan.FromSeconds(2);

    public async Task<AnalysisResult> RunAsync(
        AnalysisRequest request,
        ISandboxProvider provider,
        IProgress<AnalysisProgress>? progress,
        ChannelWriter<AnalysisEvent>? liveEvents,
        CancellationToken cancellationToken)
    {
        var options = request.Options.Normalized();
        var result = new AnalysisResult
        {
            AnalysisId = Guid.NewGuid(),
            Sample = request.Static.Sample,
            Static = request.Static,
            Options = options,
            ProviderId = provider.Id,
            IsDemo = provider.IsDemo,
            StartedAt = time.GetUtcNow(),
        };

        var stage = AnalysisStage.Preparing;
        var events = new List<AnalysisEvent>();
        var droppedForCap = 0;
        var lastLiveScore = DateTimeOffset.MinValue;
        int? liveScore = null;
        Verdict? liveVerdict = null;
        SystemSnapshot? baseline = null, after = null;
        ISandboxSession? session = null;
        var screenshots = new List<CollectedScreenshot>();

        void Report(string? message = null) => progress?.Report(new AnalysisProgress
        {
            AnalysisId = result.AnalysisId,
            Stage = stage,
            Elapsed = time.GetUtcNow() - result.StartedAt,
            EventCount = events.Count,
            ProcessCount = events.Count(e => e.Action == EventAction.ProcessStart),
            ConnectionCount = events.Count(e => e.Action == EventAction.NetworkConnect),
            LiveScore = liveScore,
            LiveVerdict = liveVerdict,
            Message = message,
            MonitoringInterrupted = result.MonitoringInterrupted,
            LatestScreenshot = screenshots.Count > 0 ? screenshots[^1].Path : null,
            CanControl = request.Control?.IsAvailable == true,
        });

        void MoveTo(AnalysisStage next)
        {
            if (!AnalysisStateMachine.CanTransition(stage, next)) throw new InvalidStageTransitionException(stage, next);
            _logger.LogInformation("Analysis {AnalysisId}: {From} -> {To}", result.AnalysisId, stage, next);
            stage = next;
            Report();
        }

        try
        {
            Report();
            if (!result.Sample.IsExecutableKind)
                throw new AnalysisFailedException("Nakhla Sandbox cannot run this type of file. Supported types: EXE, DLL, MSI, PowerShell, batch and Windows script files, and shortcuts.");

            var availability = await provider.CheckAvailabilityAsync(options.Network, cancellationToken).ConfigureAwait(false);
            if (!availability.IsReady)
            {
                var failed = availability.Checks.Where(c => !c.Passed).Select(c => c.Detail.En);
                throw new AnalysisFailedException("Unable to start the analysis environment. " + string.Join(" ", failed));
            }

            MoveTo(AnalysisStage.CreatingSandbox);
            var artifactsFolder = request.ArtifactsRoot is { } root ? Path.Combine(root, result.AnalysisId.ToString("N")) : null;
            session = await provider.CreateSessionAsync(new SandboxSessionRequest(result.AnalysisId, request.SamplePath, result.Sample, options, artifactsFolder), cancellationToken).ConfigureAwait(false);
            await session.CreateEnvironmentAsync(cancellationToken).ConfigureAwait(false);

            MoveTo(AnalysisStage.Booting);
            await session.BootAsync(cancellationToken).ConfigureAwait(false);

            MoveTo(AnalysisStage.DeployingAgent);
            await session.DeployAgentAsync(cancellationToken).ConfigureAwait(false);

            MoveTo(AnalysisStage.Ready);
            MoveTo(AnalysisStage.TransferringSample);
            await session.TransferSampleAsync(cancellationToken).ConfigureAwait(false);

            MoveTo(AnalysisStage.Analyzing);
            request.Control?.Attach(session as IInteractiveSession);
            await foreach (var signal in session.ExecuteAsync(cancellationToken).ConfigureAwait(false))
            {
                switch (signal)
                {
                    case EventsSignal es:
                        foreach (var e in es.Events)
                        {
                            if (events.Count >= request.MaxEvents) { droppedForCap++; continue; }
                            events.Add(e);
                            liveEvents?.TryWrite(e);
                        }
                        break;
                    case ScreenshotSignal shot:
                        screenshots.Add(shot.Screenshot);
                        break;
                    case MonitoringInterruptedSignal mi:
                        result.MonitoringInterrupted = true;
                        _logger.LogWarning("Analysis {AnalysisId}: monitoring interrupted ({Reason})", result.AnalysisId, mi.Reason);
                        break;
                }

                var now = time.GetUtcNow();
                if (now - lastLiveScore >= LiveScoreInterval && events.Count > 0)
                {
                    lastLiveScore = now;
                    (liveScore, liveVerdict) = ComputeLiveScore(result, events, request.EngineSettings);
                }
                Report();
            }

            request.Control?.Attach(null);
            MoveTo(AnalysisStage.CollectingEvents);
            var collected = await session.CollectAsync(cancellationToken).ConfigureAwait(false);
            screenshots.AddRange(collected.Screenshots.Where(s => screenshots.All(x => x.Path != s.Path)));
            foreach (var e in collected.RemainingEvents)
            {
                if (events.Count >= request.MaxEvents) { droppedForCap++; continue; }
                events.Add(e);
                liveEvents?.TryWrite(e);
            }
            baseline = collected.Baseline;
            after = collected.After;
            if (!collected.AgentCompleted && !result.MonitoringInterrupted)
            {
                result.MonitoringInterrupted = true;
            }

            MoveTo(AnalysisStage.Finalizing);
            await session.ShutdownAsync(cancellationToken).ConfigureAwait(false);

            MoveTo(AnalysisStage.GeneratingReport);
            if (droppedForCap > 0)
            {
                events.Add(Note(result, events, $"{droppedForCap} events were not stored because the per-analysis limit of {request.MaxEvents} was reached."));
            }
            if (result.MonitoringInterrupted && !events.Any(e => e.Action == EventAction.MonitoringInterrupted))
            {
                events.Add(new AnalysisEvent
                {
                    Sequence = NextSequence(events),
                    Timestamp = time.GetUtcNow(),
                    RelativeTime = events.Count == 0 ? TimeSpan.Zero : events.Max(e => e.RelativeTime),
                    Category = EventCategory.System,
                    Action = EventAction.MonitoringInterrupted,
                    ProcessName = "blazma",
                    Source = "host",
                    Severity = Severity.Medium,
                    Details = new Dictionary<string, string> { [DetailKeys.Reason] = "The agent did not report completion." },
                });
            }

            await AttachArtifactsAsync(result, request, screenshots, collected, cancellationToken).ConfigureAwait(false);
            engine.Process(result, events, baseline, after, request.EngineSettings);
            await ResolveContactedDomainsAsync(result, request, provider, cancellationToken).ConfigureAwait(false);
            result.CompletedAt = time.GetUtcNow();
            result.FinalStage = AnalysisStage.Completed;
            await repository.SaveAsync(result, CancellationToken.None).ConfigureAwait(false);

            MoveTo(AnalysisStage.Completed);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            stage = AnalysisStage.Cancelled;
            await FinishUnsuccessfulAsync(result, events, AnalysisStage.Cancelled, "The analysis was cancelled.", request).ConfigureAwait(false);
            Report("Cancelled");
            throw;
        }
        catch (Exception ex)
        {
            var reason = ex is AnalysisFailedException af ? af.Reason : $"The analysis failed: {ex.Message} [{stage}{Where(ex)}]";
            _logger.LogError(ex, "Analysis {AnalysisId} failed in stage {Stage}", result.AnalysisId, stage);
            stage = AnalysisStage.Failed;
            await FinishUnsuccessfulAsync(result, events, AnalysisStage.Failed, reason, request).ConfigureAwait(false);
            Report(reason);
            throw ex as AnalysisFailedException ?? new AnalysisFailedException(reason, ex);
        }
        finally
        {
            request.Control?.Attach(null);
            liveEvents?.TryComplete();
            if (session is not null)
            {
                try
                {
                    await session.ShutdownAsync(CancellationToken.None).ConfigureAwait(false);
                    await session.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Analysis {AnalysisId}: environment cleanup failed", result.AnalysisId);
                }
            }
        }
    }

    /// <summary>
    /// The opt-in lookup of contacted domains, from the host, after the sandbox is gone: only the
    /// names are sent. Never for demo data, and a failure is noted in the log, never fatal.
    /// </summary>
    private async Task ResolveContactedDomainsAsync(AnalysisResult result, AnalysisRequest request, ISandboxProvider provider, CancellationToken ct)
    {
        if (request.HostResolver is not { IsEnabled: true } resolver || provider.IsDemo) return;
        var domains = NetworkDestinations.ContactedDomains(result.NetworkDestinations);
        if (domains.Count == 0) return;
        try
        {
            result.HostResolutions = await resolver.ResolveAsync(domains, ct).ConfigureAwait(false);
            _logger.LogInformation("Analysis {AnalysisId}: looked up {Count} contacted domains from this computer", result.AnalysisId, result.HostResolutions.Count);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Analysis {AnalysisId}: looking up the contacted domains failed", result.AnalysisId);
        }
    }

    /// <summary>
    /// Adds what the session collected besides events. Dropped files and memory regions are
    /// inspected through <see cref="AnalysisRequest.Inspector"/>; a failure there is noted, never fatal.
    /// </summary>
    private async Task AttachArtifactsAsync(AnalysisResult result, AnalysisRequest request, List<CollectedScreenshot> screenshots, CollectedArtifacts collected, CancellationToken ct)
    {
        var folder = request.ArtifactsRoot is { } root ? Path.Combine(root, result.AnalysisId.ToString("N")) : null;
        string Relative(string path) => folder is not null ? Path.GetRelativePath(folder, path) : path;

        result.Reputation = request.Reputation;
        result.Screenshots = screenshots.OrderBy(s => s.RelativeTime).Select(s => new ScreenshotInfo(s.RelativeTime, Relative(s.Path), s.Width, s.Height)).ToList();
        result.PcapFile = collected.PcapPath is { } pcap ? Relative(pcap) : null;

        var dropped = new List<DroppedFileInfo>();
        foreach (var d in collected.DroppedFiles)
        {
            var report = await InspectAsync(request, d.StoredPath, Path.GetFileName(d.OriginalPath.Replace('\\', '/')), ct).ConfigureAwait(false);
            dropped.Add(new DroppedFileInfo
            {
                OriginalPath = d.OriginalPath,
                ProcessName = d.ProcessName,
                Sha256 = d.Sha256,
                Size = d.Size,
                StoredName = Relative(d.StoredPath),
                Static = report is null ? null : Retarget(report, $"dropped:{d.OriginalPath}"),
            });
        }
        result.DroppedFiles = dropped;

        var memory = new List<MemoryArtifact>();
        foreach (var m in collected.MemoryRegions)
        {
            var where = $"memory:{m.ProcessName}@0x{m.BaseAddress:X}";
            var report = await InspectAsync(request, m.StoredPath, where, ct).ConfigureAwait(false);
            memory.Add(new MemoryArtifact
            {
                ProcessId = m.ProcessId,
                ProcessName = m.ProcessName,
                BaseAddress = m.BaseAddress,
                Size = m.Size,
                Protection = m.Protection,
                Kind = m.Kind,
                Sha256 = m.Sha256,
                HasPeHeader = StartsWithMz(m.StoredPath),
                StoredName = Relative(m.StoredPath),
                Pe = report?.Pe,
                YaraMatches = report?.YaraMatches.Select(y => y with { Target = where }).ToList() ?? [],
                Artifacts = report?.Artifacts.Select(a => a with { Source = where }).ToList() ?? [],
            });
        }
        result.MemoryArtifacts = memory;
    }

    private async Task<StaticReport?> InspectAsync(AnalysisRequest request, string path, string name, CancellationToken ct)
    {
        if (request.Inspector is null) return null;
        try
        {
            return await request.Inspector.InspectAsync(path, name, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not inspect artifact {Name}", name);
            return null;
        }
    }

    /// <summary>Static results of an artifact name where they came from, so the report can say "found in the dropped file X".</summary>
    private static StaticReport Retarget(StaticReport report, string where) => report with
    {
        YaraMatches = report.YaraMatches.Select(y => y with { Target = where }).ToList(),
        Artifacts = report.Artifacts.Select(a => a with { Source = where }).ToList(),
    };

    private static bool StartsWithMz(string path)
    {
        try
        {
            using var s = File.OpenRead(path);
            return s.ReadByte() == 'M' && s.ReadByte() == 'Z';
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Failed and cancelled analyses are still recorded so History shows what happened.</summary>
    private async Task FinishUnsuccessfulAsync(AnalysisResult result, List<AnalysisEvent> events, AnalysisStage final, string reason, AnalysisRequest request)
    {
        result.FinalStage = final;
        result.FailureReason = reason;
        result.CompletedAt = time.GetUtcNow();
        try
        {
            if (events.Count > 0) engine.Process(result, events, null, null, request.EngineSettings);
            await repository.SaveAsync(result, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Could not record the {Stage} analysis {AnalysisId}", final, result.AnalysisId);
        }
    }

    private (int?, Verdict?) ComputeLiveScore(AnalysisResult result, List<AnalysisEvent> events, EngineSettings settings)
    {
        try
        {
            var scratch = new AnalysisResult
            {
                AnalysisId = result.AnalysisId,
                Sample = result.Sample,
                Static = result.Static,
                Options = result.Options,
                ProviderId = result.ProviderId,
                StartedAt = result.StartedAt,
                MonitoringInterrupted = result.MonitoringInterrupted,
            };
            engine.Process(scratch, events.ToList(), null, null, settings);
            return (scratch.Risk.Score, scratch.Risk.Verdict);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Live score computation failed");
            return (null, null);
        }
    }

    private static long NextSequence(List<AnalysisEvent> events) => events.Count == 0 ? 1 : events.Max(e => e.Sequence) + 1;

    private AnalysisEvent Note(AnalysisResult result, List<AnalysisEvent> events, string text) => new()
    {
        Sequence = NextSequence(events),
        Timestamp = time.GetUtcNow(),
        RelativeTime = events.Count == 0 ? TimeSpan.Zero : events.Max(e => e.RelativeTime),
        Category = EventCategory.System,
        Action = EventAction.AnalysisNote,
        ProcessName = "blazma",
        Source = "host",
        Details = new Dictionary<string, string> { [DetailKeys.Reason] = text },
    };
}
