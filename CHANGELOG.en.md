# Changelog

[العربية](CHANGELOG.md) · **English**

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-02

### Changed
- New name Nakhla Sandbox (formerly Blazma Sandbox): Nakhla ink-and-yellow look, Readex Pro and IBM Plex Sans Arabic, new icon, HTML and PDF reports restyled.
- Two themes, Dark and Light; a saved Midnight theme shows as Dark; one accent colour.
- Command line `nakhla-sandbox`; `blazma` still works.
- Upgrades the old install in place and keeps the old data folder when it exists.
- Stable release.

## [0.1.3] - 2026-10-14

### Added
- "Addresses the program tried to reach" table in the Network tab: IP address, port, domain, process, attempt count and outcome.
- The agent records every connection attempt, not only successful ones, so addresses appear with the internet off or simulated.
- Opt-in lookup of the contacted domains' real addresses after an analysis over DNS-over-HTTPS (domain names only).
- New rules: credential theft, downloads through built-in Windows tools, UAC bypass, ransom notes, programs disguised as Windows components, direct IP contact, repeated unanswered attempts.

### Changed
- Signed or recognised installers have their ordinary installer behaviour weighed down, with the reason shown; any stealthy behaviour cancels the reduction.
- The interface adapts to small windows, history columns stay aligned, and technical values keep their order inside Arabic text.

## [0.1.2] - 2026-10-10

### Fixed
- Analyses stopped with "the file is being used by another process": files shared with Windows Sandbox are now retried when busy, and the sample is read with full sharing.
- Failure messages name the stage and the code location.

## [0.1.1] - 2026-10-10

### Fixed
- Analyses stopped right away on Windows 11 24H2+: the sandbox is now tracked through the agent's heartbeats and `wsb`, not the `WindowsSandbox.exe` process.
- The agent starts kernel tracing without native helpers, starts every kind of sample like a double-click, survives component failures and writes `out/agent.log`.
- Three ways to start the agent, for Windows Sandbox builds where the LogonCommand does not run; longer start timeouts.
- No crashes or freezes on samples that start many processes; a `crash-*.txt` file on any unexpected exit.
- Failure messages explain the cause and include the last lines of the agent's log.

## [0.1.0] - 2026-10-09

### Added
- Desktop app (Avalonia) in the Blazma family style: graphite surfaces, Blazma orange
  accent, hexagon mark.
- Dark, Midnight and Light themes, accent colors from the Blazma family palette, density,
  UI scale and reduced motion.
- Full Arabic and English interfaces with right-to-left layout.
- Command palette (Ctrl+K), shortcuts you can change, onboarding, Security Center and
  searchable Settings.
- Static analysis: hashes, file type, entropy, PE parsing, strings and offline Authenticode
  check. Parsing runs in a separate worker process.
- Sandbox layer: provider abstraction, a Windows Sandbox provider with a locked-down `.wsb`
  profile, and an HMAC-signed file channel.
- In-sandbox ETW monitoring agent and before/after snapshots.
- Analysis engine:
  - Process graph, noise filter, persistence catalog and network map.
  - Behavior chains and 24 rules mapped to MITRE ATT&CK.
  - Explainable risk score with category caps.
- JSON rule packs, rule overrides, watchlist, trusted publishers and analysis profiles.
- Reports:
  - Report view, history and full-text search.
  - JSON export with an integrity hash, HTML export with a strict CSP, and CSV/TXT
    indicator exports.
  - Redaction.
- Comparing two analyses.
- Ask Blazma: deterministic questions and answers over a report, citing the evidence.
- Demo mode with three scenarios.
- More environments: VirtualBox and Hyper-V virtual machines restored from a clean snapshot
  around every run, for Windows Home users and longer analyses.
- Simulated internet (the new default): names resolve to a fake server inside the sandbox
  that records HTTP requests, TLS server names and uploads, with no real network.
- Screenshots of the sandbox screen, shown live and in the report; interactive mode with
  "two more minutes" and "finish now"; automatic clicking through installers.
- Files the sample creates are copied out (under neutral names), hashed and analyzed;
  memory regions with injected or unpacked code are dumped and scanned; optional pcapng.
- Static analysis: imphash, 95 capability rules, extracted values (URLs, wallets, tokens,
  Base64), Office/PDF detection, archive listing (ZIP/7z/RAR/TAR/GZip, common sample
  passwords tried) and extraction of one entry in a helper process.
- Built-in managed YARA engine and a YARA rules section on the Intelligence page.
- Web address analysis: look-alike brands, punycode, shorteners; opened in Edge inside the
  sandbox when the real network is allowed.
- Opt-in hash-only reputation (VirusTotal, MalwareBazaar) with keys protected by DPAPI.
- Optional local AI (Ollama, LM Studio, llama.cpp) in Ask Blazma, loopback-only by default.
- Report tabs for screenshots, created files and memory, code (capabilities, YARA, extracted
  values) and an ATT&CK matrix; seven new rules (31 in total).
- Exports to STIX 2.1, MISP, draft Sigma and YARA rules, and an encrypted ZIP of created files.
- `blazma` command line: static, analyze, batch, list, export, envs, with verdict exit codes.
- Optional "Analyze with Blazma Sandbox" entry in the Explorer right-click menu.
- The YARA `pe` module: header fields, sections, imports, exports, imphash, version info and PDB path, plus string operators (`contains`, `startswith`, …) and `entrypoint`.
- Printable PDF report (A4) in right-to-left Arabic or English, from the report screen and the command line (`--report x.pdf`, `export --format pdf`).
- Windows installer (Inno Setup) in Arabic and English: per-user, no administrator rights, with a desktop shortcut, the Explorer menu entry and `blazma` on the PATH.
- Single instance: opening a file from Explorer while Blazma is open sends it to the open window.
- Arabic is the default language of the app and the command line; docs are Arabic with English copies.
- 750+ automated tests, a CI workflow and publish scripts.

### Fixed
- Loading a saved analysis no longer changes the score of another analysis that is already
  open. Comparing two analyses showed the same score for both. Loading settings could also
  change the built-in default thresholds.

### Known limitations
- License not chosen yet.
