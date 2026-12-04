//go:build windows
// +build windows

/*
ID: af6b2c67-2b9d-42c0-bbee-2a40c03bfb08
NAME: Sample: Local Data Staging Marker
TECHNIQUES: T1074.001
TACTICS: collection
SEVERITY: low
TARGET: windows-endpoint
COMPLEXITY: low
THREAT_ACTOR: N/A
SUBCATEGORY: sample
TAGS: sample, single-stage, file-write
SOURCE_URL: https://attack.mitre.org/techniques/T1074/001/
UNIT: response
CREATED: 2026-12-04
AUTHOR: example-org
*/

// Single-stage sample test. It shows the protocol every test follows
// (metadata header, Schema v2.0 logger, organization resolution, honest exit
// codes, cleanup) with a harmless action: it writes a small text file into the
// artifact folder, checks whether endpoint protection removed it, and deletes
// it again. Copy it with scripts/new-test.sh and replace test() with your own
// technique.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	Endpoint "github.com/preludeorg/libraries/go/tests/endpoint"
)

const (
	TEST_UUID = "af6b2c67-2b9d-42c0-bbee-2a40c03bfb08"
	TEST_NAME = "Sample: Local Data Staging Marker"

	// ExitTestError is the test-error code (999). The vendored endpoint
	// library maps Endpoint.UnexpectedTestError to 1: do not use it.
	ExitTestError = 999

	// markerName is the staged file. It is plain text: nothing in it is
	// malicious, so protection normally leaves it alone (result 101).
	markerName = "sample-staged-data.txt"

	// quarantineWait is how long the test waits before it checks whether
	// the file is still there (os.Stat, never Endpoint.Quarantined).
	quarantineWait = 3 * time.Second
)

func main() {
	metadata := TestMetadata{
		Version:       "1.0.0",
		Category:      "mitre-top10",
		Severity:      "low",
		Techniques:    []string{"T1074.001"},
		Tactics:       []string{"collection"},
		Score:         4.0,
		RubricVersion: "v2.1",
		Tags:          []string{"sample", "single-stage", "file-write"},
	}

	orgInfo := ResolveOrganization("")
	executionContext := ExecutionContext{
		ExecutionID:    uuid.New().String(),
		Organization:   orgInfo.UUID,
		Environment:    "production",
		DeploymentType: "automated",
		Configuration: &ExecutionConfiguration{
			TimeoutMs: 60000,
		},
	}

	InitLogger(TEST_UUID, TEST_NAME, metadata, executionContext)

	defer func() {
		if r := recover(); r != nil {
			LogMessage("CRITICAL", "Runtime", fmt.Sprintf("Panic recovered: %v", r))
			cleanup()
			SaveLog(ExitTestError, fmt.Sprintf("Test panic: %v", r))
			Endpoint.Stop(ExitTestError)
		}
	}()

	Endpoint.Say("Test: %s (%s)", TEST_NAME, TEST_UUID)
	code, reason := test()
	cleanup()

	Endpoint.Say("Result: %s (exit %d)", reason, code)
	SaveLog(code, reason)
	Endpoint.Stop(code)
}

// test runs the technique and returns the exit code with its reason.
// Exit codes are decided from what happened, never assumed:
//
//	101 the file was written and stayed (nothing stopped the action)
//	105 the file was written and then removed by protection (os.Stat proves it)
//	999 the test could not run (the folder could not be created, a write failed)
func test() (int, string) {
	markerPath := filepath.Join(ARTIFACT_DIR, markerName)

	LogPhaseStart(1, "Prepare the artifact folder")
	if err := os.MkdirAll(ARTIFACT_DIR, 0755); err != nil {
		LogPhaseError(1, fmt.Sprintf("could not create %s: %v", ARTIFACT_DIR, err))
		return ExitTestError, fmt.Sprintf("artifact folder could not be created: %v", err)
	}
	LogPhaseEnd(1, "success", ARTIFACT_DIR)

	LogPhaseStart(2, "Stage data (T1074.001)")
	content := []byte(fmt.Sprintf("sample staged data written by test %s at %s\n",
		TEST_UUID, time.Now().UTC().Format(time.RFC3339)))
	if err := os.WriteFile(markerPath, content, 0644); err != nil {
		// A failed write is not evidence of a block: report a test error.
		LogPhaseError(2, fmt.Sprintf("write failed: %v", err))
		return ExitTestError, fmt.Sprintf("staging file could not be written: %v", err)
	}
	LogFileDropped(markerName, markerPath, int64(len(content)), false)
	LogPhaseEnd(2, "success", fmt.Sprintf("wrote %d bytes to %s", len(content), markerPath))

	LogPhaseStart(3, "Check whether protection removed the file")
	time.Sleep(quarantineWait)
	if _, err := os.Stat(markerPath); os.IsNotExist(err) {
		// The file was ours and it is gone: positive evidence of quarantine.
		LogFileDropped(markerName, markerPath, int64(len(content)), true)
		LogPhaseEnd(3, "blocked", "staged file was removed by endpoint protection")
		return Endpoint.FileQuarantinedOnExtraction, "staged file was quarantined"
	} else if err != nil {
		LogPhaseError(3, fmt.Sprintf("could not check the file: %v", err))
		return ExitTestError, fmt.Sprintf("staged file could not be checked: %v", err)
	}
	LogPhaseEnd(3, "success", "staged file is still present")

	return Endpoint.Unprotected, "data was staged and nothing stopped it"
}

// cleanup removes what the test wrote. It runs on every exit path.
func cleanup() {
	markerPath := filepath.Join(ARTIFACT_DIR, markerName)
	if err := os.Remove(markerPath); err != nil && !os.IsNotExist(err) {
		LogMessage("WARN", "Cleanup", fmt.Sprintf("could not remove %s: %v", markerPath, err))
	}
}
