//go:build windows
// +build windows

/*
STAGE 1: System Information Discovery
Reads the host name, the operating system and the processor count through
the Go runtime, the way a first-stage implant fingerprints a host. It starts
no process and writes nothing.
*/

// Stage binary of the multi-stage sample. build_all.sh compiles it on its own
// (this file + test_logger*.go + org_resolver.go), signs it, gzips it and the
// orchestrator embeds the result. One stage = one ATT&CK technique.
package main

import (
	"fmt"
	"os"
	"runtime"
)

const (
	TEST_UUID      = "3b741daf-7a43-453e-b436-2639877f26fa" // the orchestrator's UUID
	TECHNIQUE_ID   = "T1082"
	TECHNIQUE_NAME = "System Information Discovery"
	STAGE_ID       = 1
)

// Stage exit codes. A stage returns 126 or 105 ONLY with positive evidence
// that protection acted (an OS error code from a protection layer, a file of
// its own that vanished). Anything else that goes wrong is 999.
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
	host, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("reading the host name: %v", err)
	}
	return fmt.Sprintf("host %s, %s/%s, %d processors", host, runtime.GOOS, runtime.GOARCH, runtime.NumCPU()), nil
}
