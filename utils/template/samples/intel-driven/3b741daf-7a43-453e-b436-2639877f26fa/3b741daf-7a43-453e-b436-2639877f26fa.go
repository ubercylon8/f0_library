//go:build windows
// +build windows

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

// Multi-stage sample test: an orchestrator and two stage binaries. It shows
// the multi-stage protocol with harmless stages:
//
//   - build_all.sh builds each stage-T*.go on its own, signs it, gzips it,
//     then builds this orchestrator, which embeds the .exe.gz files;
//   - the orchestrator extracts the stages into LOG_DIR, checks with os.Stat
//     that protection did not remove them, runs them in order and copies each
//     stage's stdout/stderr to the console and to LOG_DIR/<stage>_output.txt;
//   - it writes bundle_results.json (one result per stage) and exits with the
//     chain's result.
package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	Endpoint "github.com/preludeorg/libraries/go/tests/endpoint"
)

const (
	TEST_UUID = "3b741daf-7a43-453e-b436-2639877f26fa"
	TEST_NAME = "Sample: Two-Stage Discovery Chain"

	// ExitTestError is the test-error code (999). The vendored endpoint
	// library maps Endpoint.UnexpectedTestError to 1: do not use it.
	ExitTestError = 999

	// Category and subcategory written into bundle_results.json.
	bundleCategory    = "intel-driven"
	bundleSubcategory = "sample"

	// How long the orchestrator waits after extracting the stages before it
	// checks that they are still on disk.
	quarantineWait = 3 * time.Second
)

// Stage binaries, built, signed and gzip-compressed by build_all.sh.
// The files are build outputs: they are not committed.

//go:embed 3b741daf-7a43-453e-b436-2639877f26fa-T1082.exe.gz
var stage1Compressed []byte

//go:embed 3b741daf-7a43-453e-b436-2639877f26fa-T1083.exe.gz
var stage2Compressed []byte

// killchainStage is one stage of the chain. Do not name a type "Stage": the
// logger already declares one.
type killchainStage struct {
	ID          int
	Name        string
	Technique   string
	BinaryName  string
	Compressed  []byte
	Description string
}

func main() {
	metadata := TestMetadata{
		Version:       "1.0.0",
		Category:      bundleCategory,
		Severity:      "low",
		Techniques:    []string{"T1082", "T1083"},
		Tactics:       []string{"discovery"},
		Score:         4.5,
		RubricVersion: "v2.1",
		Tags:          []string{"sample", "multi-stage", "discovery"},
	}

	orgInfo := ResolveOrganization("")
	executionContext := ExecutionContext{
		ExecutionID:    uuid.New().String(),
		Organization:   orgInfo.UUID,
		Environment:    "production",
		DeploymentType: "automated",
		Configuration: &ExecutionConfiguration{
			TimeoutMs:         120000,
			MultiStageEnabled: true,
		},
	}

	InitLogger(TEST_UUID, TEST_NAME, metadata, executionContext)

	chain := []killchainStage{
		{1, "System Information Discovery", "T1082", TEST_UUID + "-T1082.exe", stage1Compressed,
			"Reads the host name, OS and processor count"},
		{2, "File and Directory Discovery", "T1083", TEST_UUID + "-T1083.exe", stage2Compressed,
			"Lists the entries of the artifact folder"},
	}

	defer func() {
		if r := recover(); r != nil {
			LogMessage("CRITICAL", "Runtime", fmt.Sprintf("Panic recovered: %v", r))
			removeStages(chain)
			SaveLog(ExitTestError, fmt.Sprintf("Test panic: %v", r))
			Endpoint.Stop(ExitTestError)
		}
	}()

	Endpoint.Say("Test: %s (%s)", TEST_UUID, TEST_NAME)
	code, reason := run(chain)
	removeStages(chain)

	Endpoint.Say("Result: %s (exit %d)", reason, code)
	SaveLog(code, reason)
	Endpoint.Stop(code)
}

// run executes the chain and returns the exit code with its reason.
//
//	101 every stage ran without being stopped
//	105 a stage binary was removed by protection (quarantine, os.Stat proves it)
//	126 a stage was blocked (positive evidence only, see stage_launch.go)
//	999 a stage could not run for another reason (test error)
//
// The chain stops at the first block or error; later stages are "skipped".
func run(chain []killchainStage) (int, string) {
	results := make([]StageBundleDef, len(chain))
	for i, s := range chain {
		results[i] = StageBundleDef{
			Technique:   s.Technique,
			Name:        s.Name,
			Description: s.Description,
			Severity:    "low",
			Tactics:     []string{"discovery"},
			Status:      "skipped",
		}
	}
	finish := func(code int, reason string) (int, string) {
		if err := WriteStageBundleResults(TEST_UUID, TEST_NAME, bundleCategory, bundleSubcategory, results); err != nil {
			LogMessage("ERROR", "Results", fmt.Sprintf("bundle_results.json not written: %v", err))
		}
		return code, reason
	}

	// Phase 0: extract every stage, then check that each one is still there.
	LogPhaseStart(0, "Extract stage binaries")
	if err := os.MkdirAll(LOG_DIR, 0755); err != nil {
		LogPhaseError(0, err.Error())
		return finish(ExitTestError, fmt.Sprintf("%s could not be created: %v", LOG_DIR, err))
	}
	for _, s := range chain {
		if err := extractStage(s); err != nil {
			LogPhaseError(0, err.Error())
			return finish(ExitTestError, fmt.Sprintf("stage %d could not be extracted: %v", s.ID, err))
		}
	}
	time.Sleep(quarantineWait)
	LogPhaseEnd(0, "success", fmt.Sprintf("%d stage binaries extracted", len(chain)))

	for i, s := range chain {
		LogPhaseStart(s.ID, fmt.Sprintf("%s (%s)", s.Name, s.Technique))
		Endpoint.Say("Stage %d/%d: %s (%s)", s.ID, len(chain), s.Name, s.Technique)

		stagePath := filepath.Join(LOG_DIR, s.BinaryName)
		code := 0
		if _, err := os.Stat(stagePath); os.IsNotExist(err) {
			// The binary was ours and it is gone: positive evidence of quarantine.
			code = Endpoint.FileQuarantinedOnExtraction
			LogFileDropped(s.BinaryName, stagePath, 0, true)
		} else {
			code = executeStage(s, stagePath)
		}

		results[i].ExitCode = code
		switch code {
		case 0:
			results[i].Status = "success"
			results[i].Details = s.Technique + " ran without being stopped"
			LogPhaseEnd(s.ID, "success", results[i].Details)
		case Endpoint.FileQuarantinedOnExtraction, Endpoint.ExecutionPrevented, Endpoint.FileQuarantinedOnExecution:
			results[i].Status = "blocked"
			results[i].Details = fmt.Sprintf("%s stopped by protection (exit %d)", s.Technique, code)
			LogPhaseEnd(s.ID, "blocked", results[i].Details)
			return finish(code, fmt.Sprintf("stage %d (%s) was stopped", s.ID, s.Technique))
		default:
			results[i].Status = "error"
			results[i].Details = fmt.Sprintf("%s failed (exit %d)", s.Technique, code)
			LogPhaseEnd(s.ID, "error", results[i].Details)
			return finish(ExitTestError, fmt.Sprintf("stage %d (%s) failed with exit %d", s.ID, s.Technique, code))
		}
	}
	return finish(Endpoint.Unprotected, fmt.Sprintf("all %d stages ran and nothing stopped them", len(chain)))
}

// extractStage decompresses a stage in memory and writes it to LOG_DIR.
func extractStage(s killchainStage) error {
	reader, err := gzip.NewReader(bytes.NewReader(s.Compressed))
	if err != nil {
		return fmt.Errorf("opening %s: %v", s.BinaryName, err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return fmt.Errorf("decompressing %s: %v", s.BinaryName, err)
	}
	stagePath := filepath.Join(LOG_DIR, s.BinaryName)
	if err := os.WriteFile(stagePath, data, 0755); err != nil {
		return fmt.Errorf("writing %s: %v", stagePath, err)
	}
	LogFileDropped(s.BinaryName, stagePath, int64(len(data)), false)
	return nil
}

// executeStage runs a stage and returns its exit code. Its stdout and stderr
// go to the console and to LOG_DIR/<stage>_output.txt.
func executeStage(s killchainStage, stagePath string) int {
	outputPath := filepath.Join(LOG_DIR, s.BinaryName+"_output.txt")
	outFile, err := os.Create(outputPath)
	if err != nil {
		LogMessage("ERROR", s.Technique, fmt.Sprintf("output file not created: %v", err))
		return ExitTestError
	}
	defer outFile.Close()

	cmd := exec.Command(stagePath)
	cmd.Dir = LOG_DIR
	cmd.Stdout = io.MultiWriter(os.Stdout, outFile)
	cmd.Stderr = io.MultiWriter(os.Stderr, outFile)

	err = cmd.Run()
	if err == nil {
		LogProcessExecution(s.BinaryName, stagePath, cmd.Process.Pid, true, 0, "")
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		code := exitErr.ExitCode()
		LogProcessExecution(s.BinaryName, stagePath, exitErr.Pid(), false, code, exitErr.Error())
		return code
	}
	// The process never started: stage_launch.go decides whether that is a
	// protection block (Windows error code, vanished binary) or a test error.
	code, why := classifyStageLaunchError(err, stagePath)
	Endpoint.Say("  stage launch failed: %s", why)
	LogProcessExecution(s.BinaryName, stagePath, 0, false, code, err.Error())
	return code
}

// removeStages deletes the extracted stage binaries.
func removeStages(chain []killchainStage) {
	for _, s := range chain {
		p := filepath.Join(LOG_DIR, s.BinaryName)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			LogMessage("WARN", "Cleanup", fmt.Sprintf("could not remove %s: %v", p, err))
		}
	}
}
