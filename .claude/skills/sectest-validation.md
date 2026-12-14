---
name: sectest-validation
description: Final validation phase for F0RT1KA tests. Verifies all Phase 2 output files exist, syncs ES catalog, deploys to target endpoint for validation, and commits all files to git.
---

# Test Validation & Finalization

This skill handles Phase 3 of security test creation: validating all outputs, syncing to Elasticsearch, deploying for endpoint validation, and committing. It runs AFTER all Phase 2 agents (documentation, detection-rules, defense-guidance, kill-chain) have completed.

## Step 1: Verify Phase 2 Output Files

Check that all expected files were created by Phase 2 agents.

### Required Files (ALL tests)

| File | Created By | Purpose |
|------|-----------|---------|
| `README.md` | sectest-documentation agent | Overview + scoring |
| `<uuid>_info.md` | sectest-documentation agent | Detailed info card |
| `<uuid>_detections.kql` | sectest-detection-rules agent | KQL queries |
| `<uuid>_rules.yar` | sectest-detection-rules agent | YARA rules |
| `<uuid>_elastic_rules.ndjson` | sectest-detection-rules agent | Elastic EQL rules |
| `<uuid>_sigma_rules.yml` | sectest-detection-rules agent | Sigma rules |
| `<uuid>_dr_rules.yaml` | sectest-detection-rules agent | LimaCharlie D&R rules |
| `<uuid>_DEFENSE_GUIDANCE.md` | sectest-defense-guidance agent | Consolidated defense guide |

### Platform-Specific Files (based on test TARGET field)

Hardening scripts are only required for the test's target platform(s). Read the `TARGET:` field from the Go metadata to determine which scripts should exist.

| Platform Target | Required Script(s) |
|-----------------|-------------------|
| `windows-endpoint` | `<uuid>_hardening.ps1` |
| `linux-endpoint` | `<uuid>_hardening_linux.sh` |
| `macos-endpoint` | `<uuid>_hardening_macos.sh` |
| Multiple platforms | One script per target platform |
| Non-OS targets (`entra-id`, `cloud-aws`, etc.) | All 3 hardening scripts |

### Required Files (Multi-Stage Attack Tests Only)

Kill chain diagrams are required for multi-stage tests that simulate real attacks (`intel-driven/`, `mitre-top10/`). They are **NOT** generated for compliance/hygiene tests (`cyber-hygiene/`, subcategories `baseline`, `identity-tenant`, `identity-endpoint`).

| File | Created By | Purpose |
|------|-----------|---------|
| `kill_chain.html` | kill-chain-diagram-builder agent | Kill chain visualization (attack tests only) |

### Required Files (intel-driven and mitre-top10 tests only)

| File | Created By | Purpose |
|------|-----------|---------|
| `<uuid>_references.md` | sectest-documentation agent | Source provenance & references |

Not required for `cyber-hygiene/` tests (subcategories: `baseline`, `identity-tenant`, `identity-endpoint`) which derive from compliance frameworks rather than threat intelligence sources.

### Verification Procedure

```bash
cd tests_source/intel-driven/<uuid>/
ls -la *.kql *.yar *.ndjson *.yml *.yaml *.ps1 *.sh *.html *.md
```

If any files are missing, report which agent failed and which files are absent. Do NOT proceed without all required files.

## Step 2: Validate Score Consistency

Verify the score format is correct across both documentation files:

**README.md** must contain: `**Test Score**: **X.X/10**`
- Colon OUTSIDE bold markers: `**: **`
- Score value MUST be bold

**info.md** must contain: `## Test Score: X.X/10`
- Level 2 header
- Space after colon
- Same score value as README.md

Run validation if available:
```bash
./utils/validate-score-format.sh <uuid>
```

## Step 3: Validate Detection Rules Content

Quick sanity checks on detection rule files:

### Test Artifact Exclusion Check

Scan all 5 detection rule files for test framework artifacts that should NOT be present:

```bash
# These patterns should NOT appear in detection rules
grep -l 'c:\\F0' <uuid>_detections.kql <uuid>_rules.yar <uuid>_dr_rules.yaml <uuid>_sigma_rules.yml <uuid>_elastic_rules.ndjson 2>/dev/null
grep -l 'F0RT1KA' <uuid>_detections.kql <uuid>_rules.yar <uuid>_dr_rules.yaml <uuid>_sigma_rules.yml <uuid>_elastic_rules.ndjson 2>/dev/null
grep -l '/tmp/F0' <uuid>_detections.kql <uuid>_rules.yar <uuid>_dr_rules.yaml <uuid>_sigma_rules.yml <uuid>_elastic_rules.ndjson 2>/dev/null
```

If any matches are found, flag the file and request the agent to regenerate with proper technique-focused detections.

**Exception**: A single "F0RT1KA Test Attribution" rule in LimaCharlie D&R is acceptable if clearly labeled as test-framework-specific.

### KQL Alert-Evidence Columns Check

Every KQL query on an endpoint table (`Device*Events`) must return `DeviceId` and `ReportId` in its final `project` (or carry them through `summarize arg_max(...)`). Without them, a Defender custom detection built from the query raises alerts that carry the device alone: no process or file evidence, so neither an analyst nor ProjectAchilles can tie the alert to the activity.

```bash
./utils/validate-kql-columns.sh <uuid>
```

If a query is flagged, have the `sectest-detection-rules` agent regenerate it with the required columns ("Required `project` columns" in its instructions), the three `InitiatingProcess*` columns and an `// Entity mapping:` header line. Queries written only for Sentinel tables (`SecurityEvent`, `Syslog`, ...) are not checked.

## Step 4: Metadata Header & ProjectAchilles Schema Check

The test's metadata header is the load-bearing contract with ProjectAchilles' `MetadataExtractor`. PA has two parallel backends (`backend/` and `backend-serverless/`) that BOTH parse this header; schema changes must propagate to both or data will silently drop in the PA UI.

### Step 4a (MANDATORY): Metadata Header Validation

Confirm the Go file's metadata comment block is present and all v2.0 required fields are populated in the correct format. Required fields: `ID`, `NAME`, `TECHNIQUES`, `TACTICS`, `SEVERITY`, `TARGET`, `COMPLEXITY`, `THREAT_ACTOR`, `SUBCATEGORY`, `TAGS`, `AUTHOR` (`SOURCE_URL` optional).

This is the exact surface PA's `MetadataExtractor` parses. A missing required field, a malformed value (wrong casing, wrong separator), or an unrecognized enum silently drops that field in PA's UI with no error — verify the header before continuing.

### Step 4b (MANDATORY): ProjectAchilles Schema Propagation Check

Compare the metadata fields used by this test against the fields present in existing tests. If the test introduces **any new field** not already consumed by PA's current `MetadataExtractor`, flag to the user that the following files need parallel updates in BOTH `ProjectAchilles/backend/` and `ProjectAchilles/backend-serverless/` (they are mirrors):

1. `src/services/browser/metadataExtractor.ts` — add regex extraction for the new field
2. `src/types/test.ts` — add the field to `TestMetadata` / `TestDetails` interfaces
3. `src/services/browser/testIndexer.ts` — wire the field through the indexer
4. `src/services/agent/test-catalog.service.ts` — include the field in catalog persistence/lookup
5. `src/services/browser/__tests__/metadataExtractor.test.ts` — add extraction regression test

Do **NOT** auto-update PA — it is a separate repo with a different review cycle. Emit a "PA propagation checklist" in the validation output so the user can apply the updates manually.

If the test uses only fields that already exist in PA's extractor, skip propagation and note "PA schema unchanged — no propagation required."

### Step 4c (OPTIONAL, legacy): LimaCharlie → ES Catalog Sync

**Status: not in production.** No tenant currently uses the `f0rtika-test-catalog` enrichment index or the `f0rtika-results-*` pipeline. PA uses its own `achilles-results-*` ingestion independent of this sync. Skip this step for normal test-build workflows.

If the user explicitly requests a historical catalog refresh:

```bash
source .venv/bin/activate && python3 utils/sync-test-catalog-to-elasticsearch.py
```

Then in Kibana Dev Tools: `POST /_enrich/policy/f0rtika-test-enrichment/_execute`

## Step 5: Endpoint Validation

**Endpoint deployment and execution is handled by the `sectest-deploy` skill in Phase 3b.**

The full deployment procedure (SSH connectivity check, remote directory cleanup, binary deployment, remote execution with output capture, exit code interpretation, log retrieval, and remote cleanup) has been moved to the dedicated `sectest-deploy` skill for reusability — the standalone `@sectest-deploy-test` agent also uses this logic.

**Quick manual reference** (for standalone validation outside the orchestrator):

| Platform | Deploy | Execute |
|----------|--------|---------|
| Windows | `scp build/<uuid>/<uuid>.exe win:'c:\F0\'` | `ssh win 'c:\F0\<uuid>.exe'` |
| Linux | `scp build/<uuid>/<uuid> debian:/opt/f0/` | `ssh debian 'chmod +x /opt/f0/<uuid> && /opt/f0/<uuid>'` |
| macOS | `scp build/<uuid>/<uuid> mac:/opt/f0/` | `ssh mac 'xattr -cr /opt/f0/<uuid> && /opt/f0/<uuid>'` |

## Step 6: Git Commit

After successful validation, commit all files:

```bash
cd tests_source/intel-driven/<uuid>/
git add -A .
git commit -m "feat: add <test-name> security test (<uuid>)

- <brief description of technique simulated>
- MITRE ATT&CK: <techniques>
- Severity: <severity>
- Architecture: <standard/multi-stage>
- Includes: KQL, YARA, Sigma, Elastic EQL, LC D&R detection rules
- Includes: Platform-appropriate hardening scripts
- Includes: Defense guidance and IR playbook"

git push
```

## Completion Summary

After all steps pass, provide the implementation summary:

1. **Test Overview**: Technique simulated
2. **Test Score**: X.X/10 with breakdown
3. **MITRE ATT&CK Mapping**: Techniques covered
4. **Architecture**: Standard or multi-stage
5. **Files Created**: Complete list
6. **Detection Rules**: 5 rule types generated (KQL, YARA, Sigma, Elastic EQL, LC D&R)
7. **Defense Guidance**: Hardening script(s) (target platform only) + IR playbook
8. **Kill Chain**: Diagram generated (multi-stage only)
9. **Build Instructions**: Commands to compile and sign
10. **Expected Results**: Exit code meanings
11. **PA Schema Check**: Metadata header validated; PA propagation checklist (if any new fields introduced) or "PA schema unchanged"
