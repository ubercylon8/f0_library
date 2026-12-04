# AGENTS.md: writing tests for ProjectAchilles

The authoring contract of this repository, for people and for AI coding assistants. Read it before you write or change a test. `CLAUDE.md` points here.

A test is a Go program mapped to MITRE ATT&CK. ProjectAchilles syncs this repository, builds each test for its target OS, signs it, sends it to the agents, runs it, and scores the endpoint from the test's **exit code** (and, for multi-stage tests, from `bundle_results.json`). Everything below exists so that the score is honest.

## How ProjectAchilles runs a test

1. **Sync.** The console checks out `tests_source/`, `preludeorg-libraries/` and `utils/` (nothing else) and lists every folder `tests_source/<category>/<uuid>/`. Categories: `cyber-hygiene`, `intel-driven`, `mitre-top10`, `phase-aligned`.
2. **Build.** With a `build_all.sh` in the test folder, the console runs it; otherwise it runs `go mod tidy` and `go build .` in the folder, for the target OS (see [Target OS](#target-os)). Windows binaries are signed with the console's active certificate.
3. **Run.** The agent downloads the binary and starts it as SYSTEM (Windows) or root (Linux, macOS), with a time limit. Before and after every run the agent empties the top level of the log folder (`C:\F0`, `/tmp/F0`) and of the decoy folder (`ARTIFACT_DIR`). In the log folder it keeps its own files and undo files (a name containing `cleanup`, `restore`, `backup` or `state`, in any case) and, after the run only, `test_execution_log.json`, `test_execution_log.txt` and `bundle_results.json`. Nothing is kept in the decoy folder.
4. **Score.** The exit code becomes the result. When the run left a valid `bundle_results.json`, each control or stage in it becomes a result of its own.

## Rules (never break these)

1. Write binaries, logs and helper files only to the platform's `LOG_DIR` (`C:\F0` on Windows, `/tmp/F0` on Linux and macOS).
2. Create simulation artifacts (files the technique "attacks") in the platform's `ARTIFACT_DIR` (`c:\Users\fortika-test`, `/home/fortika-test`, `/Users/fortika-test`). It is a decoy folder that protection does not exclude, so it sees the file activity.
3. One test = one deployable binary. Embed everything it needs (`//go:embed`); never expect a second file on the endpoint.
4. Log with the kit's logger (`test_logger.go`, Schema v2.0) and never change its data structures.
5. Copy every child process's stdout and stderr to the console and to a file in `LOG_DIR` (see [Output capture](#output-capture)).
6. Resolve the organization with `org_resolver.go` (see [Organization UUID](#organization-uuid)).
7. Put the metadata header at the top of `<uuid>.go` (see [Metadata header](#metadata-header)).
8. Decide the exit code from what happened. Never hardcode a "protected" result, never default to one (see [Exit codes](#exit-codes)).
9. Map every test and every stage to real MITRE ATT&CK technique IDs.
10. Be safe: touch nothing outside the two folders unless the technique requires it, undo every change, clean up on every exit path (including a panic and a timeout), and never do real damage. A test simulates an adversary; it is not one. A file that undoes a change later must sit in `LOG_DIR` with `cleanup`, `restore`, `backup` or `state` in its name: before and after every run the agent deletes everything else at the top of `LOG_DIR` and everything in `ARTIFACT_DIR`.

Do not name a Go type `Stage`: the logger declares one.

## Exit codes

| Code | Meaning in ProjectAchilles | When a test returns it |
|------|----------------------------|------------------------|
| **101** | Unprotected: the attack ran | The technique completed and nothing stopped it |
| **105** | Protected: quarantined | A file the test wrote was removed by protection (confirmed with `os.Stat`) |
| **126** | Protected: execution prevented | An action was blocked, with positive evidence (below) |
| **127** | Protected: quarantined on execution | A binary was removed when it was started |
| **999** | Test error | The test could not run (prerequisite missing, unexpected failure) |
| 0 | Inconclusive | The test ended without a result; avoid it |
| 1 | Test error | What the vendored `Endpoint.UnexpectedTestError` exits with: use 999 instead |

Only 101, 105, 126 and 127 count in the Defense Score. The agent itself reports some codes: **260** when the operating system refused to start the test binary (an antivirus, an attack-surface-reduction rule or application control blocked the launch; not scored unless a connected EDR's own alert proves the block), **259** for a run that timed out, **-1** for a run that did not finish (the agent went offline or the run overran).

**Positive evidence only.** Return 105, 126 or 127 only when there is affirmative evidence that protection acted: a file of the test's own that vanished (`os.Stat` after a short wait), an operation that normally succeeds in this context failing with an OS error a protection layer emits, a service still running after a stop attempt. Absence of success is not evidence of a block. Unknown, ambiguous or benign failures are 999, never a block code. A `default: return blocked` is forbidden: it tells people their endpoint stopped an attack when nothing did.

The vendored endpoint library maps `Endpoint.UnexpectedTestError` to exit **1**. Define and use your own constant:

```go
const ExitTestError = 999 // Endpoint.UnexpectedTestError exits with 1: do not use it
```

Lessons that keep exit codes honest:

- Never put blame words ("access denied", "blocked", "prevented") in your own `fmt.Errorf` wrappers: code that classifies errors by text will read them as a block. Describe the operation, not the cause. Better: classify by OS error code, never by message text (messages are localized).
- Tests run as SYSTEM on Windows, where `HKCU` is `HKU\.DEFAULT`. Detect the context and use `HKLM` for machine-wide settings.
- Check quarantine with `time.Sleep` + `os.Stat`, not `Endpoint.Quarantined()` (it doubles absolute paths).
- Count simulation steps and protection checks separately; the exit code follows the protection checks only.
- `sc.exe` takes service names (`WinDefend`), not display names, and its empty output proves nothing: re-query the service before calling it blocked.
- Evidence from an event log (for example a protection event in the last minute) is deduplicated by the product on quick re-runs: a second run may honestly end 999. Do not widen the window or add a fallback to "fix" that.
- Never use UPX or another packer: packer entropy triggers detections and poisons the result. Compress embedded binaries with gzip instead.

## Test Results Schema v2.0

Every test logs with Schema v2.0:

```go
InitLogger(testID, testName string, metadata TestMetadata, executionContext ExecutionContext)
```

- `TestMetadata`: `Version` (semantic version of the test), `Category`, `Severity`, `Techniques`, `Tactics`, `Score`, `RubricVersion`, `Tags`.
- `ExecutionContext`: `ExecutionID` (a new UUID per run, `uuid.New().String()`), `Organization` (`orgInfo.UUID`), `Environment`, `DeploymentType`.
- Call `SaveLog(code, reason)` before `Endpoint.Stop(code)` on every exit path. Stage binaries call `AttachLogger` instead of `InitLogger`.
- Use semantic versions for `Version` and official ATT&CK IDs for `Techniques` (`T1059.001`) and kebab-case tactic names (`defense-evasion`).

**Score** (0-10, the same number as in the README and the info card) rates the test, not the endpoint. With `RubricVersion: "v2.1"` it has two parts: realism (0-7: how closely the APIs, identifiers, telemetry and execution context match the real technique) and structure (0-3: schema and metadata, documentation, logging, operational hygiene such as size and time limits). A safety gate comes first: a test that is not safe gets no score.

## Organization UUID

1. Copy `org_resolver.go` from a sample (never edit it in place).
2. `go.mod` requires `github.com/google/uuid v1.6.0`.
3. In `main()`: `orgInfo := ResolveOrganization("")` and `Organization: orgInfo.UUID` in the `ExecutionContext`.

ProjectAchilles files each result under the organization of the agent that ran it; this field fills the test's own log. The resolver reads `organization-registry.json` from `C:\F0`, `/etc/f0rt1ka` or `signing-certs/` and falls back to `unknown` when there is none, which is fine.

## Required files

In `tests_source/<category>/<uuid>/` (lower-case UUID):

| File | Why |
|------|-----|
| `<uuid>.go` | The test, starting with the metadata header |
| `test_logger.go`, `test_logger_<os>.go` | The kit's logger, copied unchanged (one `test_logger_<os>.go` per target OS) |
| `org_resolver.go` | The kit's organization resolver, copied unchanged |
| `go.mod`, `go.sum` | Module `<uuid>`; `replace` lines to `../../../preludeorg-libraries/go/tests/...` |
| `README.md` | Title, `**Test Score**: **N/10**`, `## Overview` (the console shows it) |
| `<uuid>_info.md` | Information card: `## Test Score: N/10`, description, stages, detection opportunities, safety |
| `<uuid>_references.md` | Sources: threat reports, advisories, ATT&CK pages |
| Detection files | At least one: `<uuid>_sigma_rules.yml`, `<uuid>_detections.kql`, `<uuid>_rules.yar`, `<uuid>_elastic_rules.ndjson`, `<uuid>_dr_rules.yaml` |
| Defense files | At least one: `<uuid>_hardening.ps1` (or `_hardening_<name>.ps1` / `.sh`), `<uuid>_DEFENSE_GUIDANCE.md` |
| `build_all.sh` | Only for tests that compile more than one program (multi-stage, multi-binary) |

Start a new test by copying one (`achilles tests new` or `scripts/new-test.sh`): the copy has all of these with the new UUID. Check it with `achilles tests validate`.

PowerShell scripts (defense files included) check for administrator rights and set the execution policy to `Bypass` for their own process. Hardening scripts are reversible (`-Undo`) and report without changing anything unless asked.

## Metadata header

The first `/* ... */` comment of `<uuid>.go`. The console reads it to list the test; a missing or malformed field is silently dropped, with no error.

```go
//go:build windows

/*
ID: 3b741daf-7a43-453e-b436-2639877f26fa
NAME: Sample: Two-Stage Discovery Chain
TECHNIQUES: T1082, T1083
TACTICS: discovery
SEVERITY: low
TARGET: windows-endpoint
COMPLEXITY: low
THREAT_ACTOR: N/A
SUBCATEGORY: sample
TAGS: sample, multi-stage, discovery
SOURCE_URL: https://attack.mitre.org/tactics/TA0007/
UNIT: response
CREATED: 2026-12-04
AUTHOR: example-org
*/
package main
```

| Field | Required | Values |
|-------|----------|--------|
| `ID` | Yes | The test's UUID, equal to the folder name |
| `NAME` | Yes | Human-readable name |
| `TECHNIQUES` | Yes | `T1562.001, T1059.001` |
| `TACTICS` | Yes | Kebab case: `defense-evasion, execution` |
| `SEVERITY` | Yes | `critical`, `high`, `medium`, `low`, `informational` |
| `TARGET` | Yes | `windows-endpoint`, `linux-endpoint`, `macos-endpoint`, `active-directory`, `entra-id`, ... |
| `COMPLEXITY` | Yes | `low` (< 30 s), `medium` (30 s - 5 min), `high` (> 5 min) |
| `THREAT_ACTOR` | Yes | The actor emulated, or `N/A` |
| `SUBCATEGORY` | Yes | `ransomware`, `apt`, `c2`, `baseline`, ... |
| `TAGS` | Yes | Free keywords |
| `SOURCE_URL` | No | The primary source, or `N/A` |
| `UNIT`, `CREATED`, `AUTHOR` | Yes | Owning team, creation date, author |

Never write `*/` inside a value: it ends the comment.

## Score format

- `README.md`: `**Test Score**: **8.5/10**` (the colon outside the bold markers).
- `<uuid>_info.md`: `## Test Score: 8.5/10` (a level-2 heading, plain score).

## Target OS

The console builds a test for the OS of the `//go:build` tag of `<uuid>.go`; without one, for the one OS the other `.go` files are tagged for; otherwise (untagged, or tags for several OSes) for the console's platform setting, which is Windows unless the console's administrator changed it. An untagged test is therefore not always a Windows test. The CI workflow assumes Windows in that case.

| Platform | `LOG_DIR` | `ARTIFACT_DIR` | Build tag | Binary |
|----------|-----------|----------------|-----------|--------|
| Windows | `C:\F0` | `c:\Users\fortika-test` | `//go:build windows` | `<uuid>.exe` |
| Linux | `/tmp/F0` | `/home/fortika-test` | `//go:build linux` | `<uuid>` |
| macOS | `/tmp/F0` | `/Users/fortika-test` | `//go:build darwin` | `<uuid>` |

`LOG_DIR` and `ARTIFACT_DIR` are declared in the platform logger files (`test_logger_windows.go`, `test_logger_linux.go`, `test_logger_darwin.go`, each tagged for its OS); `test_logger.go` is shared and untagged. Copy the shared file and the file of each OS the test targets.

Build commands (from the test folder; the console does the same):

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o <uuid>.exe .
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -o <uuid> .
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -o <uuid> .
```

`go build .` builds the whole folder as one program, so a folder without `build_all.sh` must hold exactly one `main()`. Windows tests may require `golang.org/x/sys` (registry, Win32 calls); Linux and macOS tests do not need it.

**Signing.** The console signs Windows binaries with Authenticode (its active certificate) and macOS binaries ad hoc; Linux binaries are not signed. Signing helps with application control and reputation checks; it does not exempt a binary from behaviour-based rules, and a block by such a rule is a real result. On macOS, Gatekeeper may quarantine a copied binary: `xattr -cr <binary>` before running it by hand.

## Output capture

When a test starts another program (an embedded tool, a stage binary), copy its stdout and stderr to the console and to `LOG_DIR/<binary-name>_output.txt`:

```go
outFile, err := os.Create(filepath.Join(LOG_DIR, name+"_output.txt"))
if err != nil { /* log it, return 999 */ }
defer outFile.Close()
cmd := exec.Command(path)
cmd.Stdout = io.MultiWriter(os.Stdout, outFile)
cmd.Stderr = io.MultiWriter(os.Stderr, outFile)
err = cmd.Run()
```

## Multi-stage tests

Use one binary for a test of one or two techniques. For a chain of three or more, use an orchestrator and one **stage binary per technique**: a detection or a block is then attributed to one technique, and a quarantined stage does not take the others with it. Sample: `tests_source/intel-driven/3b741daf-7a43-453e-b436-2639877f26fa/`.

- Stage sources are `stage-<technique>.go` (`stage-T1082.go`); each declares `STAGE_ID` and starts with a `STAGE <n>: <name>` comment (the console shows it).
- The stage binary is `<uuid>-<technique>.exe`, embedded gzip-compressed as `<uuid>-<technique>.exe.gz`. The console recognises these names as built from source; any other embedded file is a dependency someone must upload.
- The orchestrator extracts the stages into `LOG_DIR`, waits, checks with `os.Stat` that each is still there (gone = 105), runs them in order, captures their output, and stops the chain at the first block. When a stage cannot even be started, `stage_launch.go` decides from the Windows error code whether that was a protection block (126) or not (999).
- A stage exits 0 when its technique ran, 126/105/127 with positive evidence of a block, 999 otherwise.

**Multi-binary bundles** (cyber-hygiene) follow the same pattern with validators instead of stages: each validator is a separate embedded binary, so a quarantined validator does not stop the others.

### build_all.sh

The console runs `bash tests_source/<category>/<uuid>/build_all.sh` from the repository root, with:

- `GOOS`, `GOARCH` and `CGO_ENABLED=0` set for the target;
- when Windows is a target and the console has a signing certificate: `F0_SIGN_CERT_PATH` (the PFX) and `F0_SIGN_CERT_PASS_FILE` (a temporary file holding its password; pass it with `osslsigncode -readpass`, never on a command line);
- an allowlisted environment only (`PATH`, `HOME`, the Go variables, proxy and CA settings, ...): the backend's secrets are not in it. An administrator can add names with `BUILD_ENV_PASSTHROUGH`. It is not a sandbox: the script runs as the backend's user;
- five minutes per build step.

The script must find its files from its own location, with this form (the samples use it):

```bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEST_DIR="${SCRIPT_DIR}"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"   # tests_source/<category>/<uuid>/
```

Never the older `TEST_DIR="tests_source/${TEST_UUID}"` form: the console rewrites it for a test in a category folder, but your CI and a local run do not, so the same script builds in one place and fails in the other.

The script must also leave the final binary at `build/<uuid>/<uuid>[.exe]` inside the test folder, sign every stage **before** embedding it, stop the build when signing is configured and fails (never embed an unsigned stage into a signed orchestrator), build unsigned with a warning when no signing is configured (CI does that), gzip stages (no packers), and remove its temporary files. Never commit build outputs (`*.exe`, `*.exe.gz`, `build/`).

### bundle_results.json

A multi-stage or bundle test writes `bundle_results.json` into `LOG_DIR`, and ProjectAchilles turns each entry of `controls` into a result of its own. The kit writes it for you: `WriteStageBundleResults(TEST_UUID, TEST_NAME, category, subcategory, stages)`, called on every exit path once the chain has ended.

- `bundle_id` must equal the test's UUID, or the agent ignores the file and reports only the exit code.
- Each control has a `control_id` (unique in the test; for stages, the technique), `control_name`, `exit_code`, `compliant`, `severity`, `techniques`, `tactics`, `skipped`, `details`, and optionally a one-line `description`. Its results are stored under `<uuid>::<control_id>`.
- `WriteStageBundleResults` maps a stage that ran (0) to 101, keeps 105/126/127 (protected) and 999 (error), and marks stages after the end of the chain `skipped` (exit 0, left out of the score). The overall code it records is 126 when any stage was blocked, 999 when a stage failed and none was blocked, 101 when every stage ran.
- Cyber-hygiene bundles report configuration checks instead of stages: a compliant control is protected, a non-compliant one unprotected, a check that could not be made is `skipped`.

The agent also passes a folder of its own in `F0_BUNDLE_DIR` and reads `bundle_results.json` there first, then in `LOG_DIR`. It reads the file from the log folder only from a real folder (not a link) that, on Linux and macOS, is owned by root or the agent and not writable by group or others; on Windows the folder is only checked to be a real folder. The file must be a regular file of at most 16 MiB. A test that writes elsewhere gets no per-stage results.

## Embedded files and the version fingerprint

The console gives every test a version: a fingerprint of its build inputs. When the fingerprint changes after a Sync, the test reads **Rebuild needed**, and results of the old build read **older**.

- **Counted:** every file in the test folder, except the ones below; for a test synced with git, also `preludeorg-libraries/`, the category's `shared/` folder, `utils/resolve_org.sh` and `utils/codesign`. A change to any of these asks every test that builds with them for a rebuild.
- **Left out** (documentation and detection content, so that editing a rule never asks for a rebuild): files ending in `.md`, `.html`, `.kql`, `.yar`, `.yara` or `.ndjson`, and files named `<uuid>_sigma_rules.yml`, `<uuid>_dr_rules.yaml`, `<uuid>_hardening.ps1`, `<uuid>_hardening_<name>.ps1` or `<uuid>_hardening_<name>.sh` (a lower-case UUID, then exactly that name). A change to them shows as "documentation changed".
- **Never embed a left-out file.** If `//go:embed` takes in one of those files (by name, through a pattern such as `*.ps1`, or inside an embedded folder), the binary changes when the file changes but the version does not: the console marks the build **Unknown build** ("embeds a file that versions do not cover") and its results **version unknown**, and rebuilding does not help. Give an embedded script a name that is a build input (`apply_hardening.ps1`, not `<uuid>_hardening.ps1`). `achilles tests validate` reports it as `embeds_left_out`.
- Files `build_all.sh` builds and embeds (stages) are covered by the source they are built from. A binary someone uploads in the console for a test is tracked separately from the fingerprint.

## Kit version

`KIT_VERSION` at the repository root is the version of the test kit (the logger, the organization resolver and the results protocol) this repository carries. Each kit file in a test (`test_logger*.go`, `org_resolver.go`) starts with the marker line `// achilles-kit: <n>`, alone on line 1, followed by a blank line. Keep the marker when you copy a kit file, and never edit kit files inside a test: copy them again from a newer template instead (see README.md, "Update the kit"). The console flags a test whose marker is below the oldest kit version it supports.

## Binary size

The agent downloads the binary within a time budget (5 minutes by default). Keep the final binary under 10 MB where you can; between 25 and 50 MB, explain why in the info card; above 50 MB, do not ship: trim embedded runtimes (.NET trimmed or AOT builds), make the test fetch bulk payloads at run time from a location you control, split the test, and check that stages are gzip-compressed.

## Before you commit

1. `achilles tests validate .` reports nothing.
2. The test builds for its target OS: single-binary: `go vet .` is clean and `go build .` works; multi-stage: `./build_all.sh` works (`go vet .` does not apply to a folder of several programs).
3. It ran on a test endpoint, and you read `test_execution_log.json` and the exit code: does the code say what really happened?
4. README, info card and score agree; the info card explains the score and every stage.
5. No certificate, password, token, internal host name or build output is staged (`git status`).
