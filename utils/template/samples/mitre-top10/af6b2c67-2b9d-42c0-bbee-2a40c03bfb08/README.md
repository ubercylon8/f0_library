# Sample: Local Data Staging Marker

**Test Score**: **4.0/10**

## Overview

A single-stage sample test that shows the protocol every test in this repository follows: the metadata header, the Schema v2.0 logger, organization resolution, exit codes decided from evidence, and cleanup on every exit path. It stages data the harmless way: it writes a small plain-text file into the decoy folder (`ARTIFACT_DIR`, `c:\Users\fortika-test`), waits three seconds, checks with `os.Stat` whether endpoint protection removed it, and deletes it.

Nothing in the file is malicious, so on most endpoints the result is **101** (nothing stopped the action). Use the sample as a starting point (`scripts/new-test.sh mitre-top10 af6b2c67-2b9d-42c0-bbee-2a40c03bfb08 "My test"`), not as evidence about an endpoint.

## MITRE ATT&CK Mapping

- **Tactic**: Collection
- **Technique**: T1074.001 - Data Staged: Local Data Staging

## Test Execution

1. Create the artifact folder if it does not exist.
2. Write `sample-staged-data.txt` into it.
3. Wait three seconds and check that the file is still there.
4. Remove the file.

## Expected Outcomes

| Exit code | Outcome | Meaning |
|-----------|---------|---------|
| 101 | Unprotected | The file was written and stayed |
| 105 | Protected | The file was written and then removed by protection |
| 999 | Test error | The folder or the file could not be written |

## Build

The console builds it with `go build .` for Windows (the `//go:build windows` tag of the main file). By hand, from this folder:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o af6b2c67-2b9d-42c0-bbee-2a40c03bfb08.exe .
```
