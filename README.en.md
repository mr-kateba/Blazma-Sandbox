<p align="center">
  <img src="assets/nakhla-sandbox-256.png" width="96" alt="Nakhla Sandbox logo" />
</p>

<h1 align="center">Nakhla Sandbox</h1>
<p align="center">Analyze suspicious Windows files in an isolated sandbox and get a report you can read.</p>

[العربية](README.md) · **English**

Formerly Blazma Sandbox.

![Report overview](docs/screenshots/03-report-overview-en.png)

## What it does

Nakhla Sandbox looks at a file without running it, then runs it inside a disposable
**Windows Sandbox** (or your own VirtualBox / Hyper-V virtual machine), records what it does
and explains the result:

- **What happened:** a timeline, a process tree and behavior chains.
- **Why it matters:** plain explanations and a risk score you can trace rule by rule.
- **The evidence:** every finding links to the events it is based on.

It also lists and extracts archives (ZIP, 7z, RAR, TAR, GZip), checks web addresses, scans with
your own YARA rules, detects persistence, maps findings to MITRE ATT&CK, compares two analyses,
and exports HTML, PDF, JSON, STIX 2.1, MISP, and draft Sigma and YARA rules. It has a command line
(`nakhla-sandbox`; the old name `blazma` still works) for scripts. Arabic and English.

Nakhla Sandbox is not an antivirus. A high score describes observed behavior; it does not by
itself prove that a file is malicious. Use it for defensive analysis and authorized research.

## Download

- [Latest release](https://github.com/mr-kateba/Blazma-Sandbox/releases/latest): `NakhlaSandbox-<version>-setup.exe` or the portable ZIP.
- Or install and update it from the [Nakhla launcher](https://github.com/mr-kateba/blazma-launcher-releases/releases/latest).

The installer is per-user and needs no administrator rights. It replaces an existing Blazma
Sandbox install in place and keeps your analyses, settings and saved API keys. Windows
SmartScreen may warn because the program is not code-signed: choose **More info**, then **Run anyway**.

**Requirements:** Windows 10 1903+ or Windows 11. Running files needs Windows Sandbox (Pro,
Enterprise or Education, with virtualization on) or a prepared VirtualBox / Hyper-V machine,
see [docs/VIRTUAL-MACHINES.en.md](docs/VIRTUAL-MACHINES.en.md). The demo analysis works everywhere.

## Screenshots

| | |
|---|---|
| ![Dashboard](docs/screenshots/01-dashboard-en.png) | ![Timeline](docs/screenshots/04-report-timeline-en.png) |
| ![Settings](docs/screenshots/15-settings-appearance-en.png) | ![Arabic report](docs/screenshots/03-report-overview-ar.png) |

The screenshots use the built-in demo analysis (synthetic data, labelled DEMO).

## Build from source

Needs the .NET 10 SDK on Windows.

```powershell
git clone https://github.com/mr-kateba/Blazma-Sandbox
cd Blazma-Sandbox
dotnet build Blazma.Sandbox.slnx
dotnet test  Blazma.Sandbox.slnx
pwsh scripts/publish.ps1   # publish/NakhlaSandbox + the installer when Inno Setup 6 is installed
```

More: [architecture](docs/ARCHITECTURE.en.md) · [command line](docs/CLI.en.md) · [YARA](docs/YARA.en.md) ·
[rule packs](docs/RULE-PACKS.en.md) · [virtual machines](docs/VIRTUAL-MACHINES.en.md) · [security model](SECURITY.en.md) ·
[contributing](CONTRIBUTING.en.md) · [release notes](docs/releases).

## Privacy

Everything stays on your computer: no telemetry, no uploads. VirusTotal and MalwareBazaar
lookups and the local AI model are off until you turn them on; even then only a file's SHA-256
(or the redacted report, for a local AI server) is sent, never the file. API keys are encrypted
with Windows DPAPI. Data lives in `%LocalAppData%\Nakhla\Sandbox` (or `%LocalAppData%\Blazma\Sandbox`
for installs from before the rename) and is kept when you uninstall.

## Licence

MIT, see [LICENSE](LICENSE). Readex Pro, IBM Plex Sans Arabic and IBM Plex Mono are under the SIL
Open Font License ([assets/fonts](assets/fonts)).
