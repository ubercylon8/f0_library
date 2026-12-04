//go:build windows
// +build windows

/*
STAGE 2: File and Directory Discovery
Lists the entries of the artifact folder and counts them, the way an implant
looks around before staging data. It reads names only, never file contents,
and writes nothing.
*/

// Stage binary of the multi-stage sample. See stage-T1082.go.
package main

import (
	"fmt"
	"os"
)

const (
	TEST_UUID      = "3b741daf-7a43-453e-b436-2639877f26fa" // the orchestrator's UUID
	TECHNIQUE_ID   = "T1083"
	TECHNIQUE_NAME = "File and Directory Discovery"
	STAGE_ID       = 2
)

// Stage exit codes: see stage-T1082.go.
const (
	StageSuccess = 0
	StageBlocked = 126
	StageError   = 999
)

func main() {
	AttachLogger(TEST_UUID, fmt.Sprintf("Stage %d: %s", STAGE_ID, TECHNIQUE_ID))
	LogStageStart(STAGE_ID, TECHNIQUE_ID, TECHNIQUE_NAME)

	summary, err := performTechnique()
	if err != nil {
		LogMessage("ERROR", TECHNIQUE_ID, err.Error())
		LogStageEnd(STAGE_ID, TECHNIQUE_ID, "error", err.Error())
		fmt.Fprintf(os.Stderr, "stage %d error: %v\n", STAGE_ID, err)
		os.Exit(StageError)
	}

	fmt.Printf("stage %d (%s): %s\n", STAGE_ID, TECHNIQUE_ID, summary)
	LogStageEnd(STAGE_ID, TECHNIQUE_ID, "success", summary)
	os.Exit(StageSuccess)
}

// performTechnique returns a one-line summary of what it found.
func performTechnique() (string, error) {
	if err := os.MkdirAll(ARTIFACT_DIR, 0755); err != nil {
		return "", fmt.Errorf("creating %s: %v", ARTIFACT_DIR, err)
	}
	entries, err := os.ReadDir(ARTIFACT_DIR)
	if err != nil {
		// Not evidence of a block (Rule 8): an unreadable folder is a test error.
		return "", fmt.Errorf("listing %s: %v", ARTIFACT_DIR, err)
	}
	dirs := 0
	for _, e := range entries {
		if e.IsDir() {
			dirs++
		}
	}
	return fmt.Sprintf("%s holds %d entries (%d folders)", ARTIFACT_DIR, len(entries), dirs), nil
}
