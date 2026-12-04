# Sample: Local Data Staging Marker

## Test Information

**Test ID**: af6b2c67-2b9d-42c0-bbee-2a40c03bfb08
**Test Name**: Sample: Local Data Staging Marker
**Severity**: Low
**MITRE ATT&CK**: T1074.001

## Description

A single-stage sample. It writes one plain-text file into the artifact folder, checks whether endpoint protection removes it, and deletes it. It exists to show the structure of a test (metadata header, logger, organization resolution, exit codes, cleanup), not to measure an endpoint.

## Test Score: 4.0/10

The score rates the test itself, not the endpoint. This sample scores low on realism on purpose: an adversary stages real data with real tools, and a plain-text file in a decoy folder is not something protection is expected to stop. It scores full marks on structure.

| Part | Score | Why |
|------|-------|-----|
| Realism (0-7) | 1.5 | Real file-system API, but harmless content and a decoy location |
| Structure (0-3) | 2.5 | Schema v2.0 logger, complete header, docs, cleanup on every path |

## Detection Opportunities

- File creation of `sample-staged-data.txt` under `C:\Users\fortika-test\` (see `af6b2c67-2b9d-42c0-bbee-2a40c03bfb08_sigma_rules.yml`).
- A process that writes a file and deletes it again a few seconds later.

## Safety

- Writes one small text file, only in the artifact folder, and removes it on every exit path, including a panic.
- Starts no process, opens no network connection, needs no administrator rights.
