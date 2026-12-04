# Sample: Two-Stage Discovery Chain

**Test Score**: **4.5/10**

## Overview

A multi-stage sample test: an orchestrator and two stage binaries, one ATT&CK technique each. It shows the multi-stage protocol with harmless stages. `build_all.sh` builds, signs and gzips each stage, then builds the orchestrator that embeds them. The orchestrator extracts the stages into `C:\F0`, checks that protection did not remove them, runs them in order (each stage's output goes to the console and to `C:\F0\<stage>_output.txt`), writes `bundle_results.json` with one result per stage, and exits with the chain's result.

Both stages only read information, so on most endpoints the result is **101**. Use the sample as a starting point (`scripts/new-test.sh intel-driven 3b741daf-7a43-453e-b436-2639877f26fa "My chain"`), not as evidence about an endpoint.

## MITRE ATT&CK Mapping

- **Tactic**: Discovery
- **Technique**: T1082 - System Information Discovery
- **Technique**: T1083 - File and Directory Discovery

## Test Execution

| Stage | Technique | What it does |
|-------|-----------|--------------|
| 1 | T1082 | Reads the host name, operating system and processor count (Go runtime, no process started) |
| 2 | T1083 | Lists the entries of the artifact folder (names only) |

The chain stops at the first stage that is blocked or fails; later stages are reported as skipped.

## Expected Outcomes

| Exit code | Outcome | Meaning |
|-----------|---------|---------|
| 101 | Unprotected | Every stage ran without being stopped |
| 105 | Protected | A stage binary was removed by protection after extraction |
| 126 | Protected | A stage was blocked at launch (a Windows protection error code) |
| 999 | Test error | A stage could not run for another reason |

Each stage is also a result of its own in ProjectAchilles (`bundle_results.json`).

## Build

```bash
./build_all.sh            # unsigned unless signing is configured, see the script header
```

Output: `build/3b741daf-7a43-453e-b436-2639877f26fa/3b741daf-7a43-453e-b436-2639877f26fa.exe` in this folder.
