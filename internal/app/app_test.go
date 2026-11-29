package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AlkhHady/WinNyx/internal/assessment"
	"github.com/AlkhHady/WinNyx/internal/collector"
	"github.com/AlkhHady/WinNyx/internal/model"
)

type testCollector struct {
	id    string
	name  string
	phase model.Phase
}

func (c testCollector) ID() string         { return c.id }
func (c testCollector) Name() string       { return c.name }
func (c testCollector) Phase() model.Phase { return c.phase }
func (c testCollector) Run(ctx context.Context, cfg collector.Config) collector.Result {
	return collector.Result{ItemCounts: map[string]int{"items": 2}}
}

func defaultTestMeta() model.BuildMetadata {
	return model.BuildMetadata{
		ToolName:  "WinNyx",
		Version:   "0.1.0",
		Author:    "Alkhalifi Zikri Hady",
		GitHubURL: "https://github.com/AlkhHady",
		Copyright: "Copyright (c) 2026 AlkhHady",
	}
}

func TestRunInvalidInputThenExit(t *testing.T) {
	var out bytes.Buffer
	reportDir := t.TempDir()

	err := Run(context.Background(), Options{
		Metadata:         defaultTestMeta(),
		ExecutionContext: model.ExecutionContext{Hostname: "WIN-TEST", Username: "tester"},
		Registry:         collector.NewRegistry(),
		Engine:           assessment.NewEngine(),
		ReportBaseDir:    reportDir,
		UseColor:         false,
		In:               strings.NewReader("99\n0\n"),
		Out:              &out,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	text := out.String()
	if strings.Contains(text, "\x1b[") {
		t.Fatalf("expected no ANSI escapes when UseColor=false")
	}
	if !strings.Contains(text, "[nyx]> ") {
		t.Fatalf("expected [nyx]> prompt in output")
	}
	if !strings.Contains(text, `Invalid selection "99"`) {
		t.Fatalf("expected invalid selection feedback, got:\n%s", text)
	}
	if !strings.Contains(text, "Alkhalifi Zikri Hady") {
		t.Fatalf("expected configured author in banner")
	}

	entries, err := os.ReadDir(reportDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected no reports written when exiting on 0, entries=%v err=%v", entries, err)
	}
}

func TestRunExecutesSinglePhaseAndWritesReports(t *testing.T) {
	reg := collector.NewRegistry()
	reg.Register(testCollector{id: "host.info", name: "Host Info", phase: model.PhaseHostEnum})
	reg.Register(testCollector{id: "ad.info", name: "AD Info", phase: model.PhaseADEnum})

	var out bytes.Buffer
	reportDir := t.TempDir()

	err := Run(context.Background(), Options{
		Metadata:         defaultTestMeta(),
		ExecutionContext: model.ExecutionContext{Hostname: "WIN-HOST01", Username: "analyst"},
		Registry:         reg,
		Engine:           assessment.NewEngine(),
		ReportBaseDir:    reportDir,
		UseColor:         true,
		In:               strings.NewReader("1\n"),
		Out:              &out,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	text := out.String()
	if !strings.Contains(text, "\x1b[1;38;2;92;45;145m") || !strings.Contains(text, "\x1b[1;38;2;0;120;212m") {
		t.Fatalf("expected purple #5C2D91 and blue #0078D4 ANSI codes when UseColor=true")
	}
	if !strings.Contains(text, "Host Info") || strings.Contains(text, "AD Info") {
		t.Fatalf("expected only Host Info collector to run, output:\n%s", text)
	}

	matches, err := filepath.Glob(filepath.Join(reportDir, "WIN-HOST01", "*", "report.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 report.json generated, matches=%v err=%v", matches, err)
	}
	htmlMatches, err := filepath.Glob(filepath.Join(reportDir, "WIN-HOST01", "*", "report.html"))
	if err != nil || len(htmlMatches) != 1 {
		t.Fatalf("expected 1 report.html generated, matches=%v err=%v", htmlMatches, err)
	}
}

func TestRunADPhaseAcceptsScopePrompts(t *testing.T) {
	reg := collector.NewRegistry()
	var capturedScope map[string]string

	reg.Register(scopeCaptureCollector{
		onRun: func(scope map[string]string) {
			capturedScope = scope
		},
	})

	var out bytes.Buffer
	err := Run(context.Background(), Options{
		Metadata:         defaultTestMeta(),
		ExecutionContext: model.ExecutionContext{Hostname: "WIN-AD01", Username: "domuser"},
		Registry:         reg,
		Engine:           assessment.NewEngine(),
		ReportBaseDir:    t.TempDir(),
		UseColor:         false,
		In:               strings.NewReader("3\ndc01.corp.local\nDC=corp,DC=local\n"),
		Out:              &out,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if capturedScope["dc"] != "dc01.corp.local" || capturedScope["base_dn"] != "DC=corp,DC=local" {
		t.Fatalf("unexpected AD scope captured: %+v", capturedScope)
	}
}

func TestRunADAssessmentPhaseAcceptsScopeAndWritesReports(t *testing.T) {
	reg := collector.NewRegistry()
	reg.Register(testCollector{id: "ad.assessment", name: "AD Assessment", phase: model.PhaseADAssess})
	var out bytes.Buffer
	reportDir := t.TempDir()
	err := Run(context.Background(), Options{
		Metadata:         defaultTestMeta(),
		ExecutionContext: model.ExecutionContext{Hostname: "WIN-AD01", Username: "domuser"},
		Registry:         reg,
		Engine:           assessment.NewEngine(),
		ReportBaseDir:    reportDir,
		In:               strings.NewReader("4\ndc01.corp.local\nDC=corp,DC=local\n"),
		Out:              &out,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !strings.Contains(out.String(), "Starting Phase 4: Active Directory Security Assessment") || !strings.Contains(out.String(), "AD Assessment") {
		t.Fatalf("expected Phase 4 collection and reporting, output:\n%s", out.String())
	}
	jsonReports, err := filepath.Glob(filepath.Join(reportDir, "WIN-AD01", "*", "report.json"))
	if err != nil || len(jsonReports) != 1 {
		t.Fatalf("expected one Phase 4 JSON report, paths=%v err=%v", jsonReports, err)
	}
	htmlReports, err := filepath.Glob(filepath.Join(reportDir, "WIN-AD01", "*", "report.html"))
	if err != nil || len(htmlReports) != 1 {
		t.Fatalf("expected one Phase 4 HTML report, paths=%v err=%v", htmlReports, err)
	}
}

func TestRunWritesPartialCollectionErrorsIntoReports(t *testing.T) {
	reg := collector.NewRegistry()
	reg.Register(failingCollector{})
	reportDir := t.TempDir()
	var out bytes.Buffer
	err := Run(context.Background(), Options{
		Metadata:         defaultTestMeta(),
		ExecutionContext: model.ExecutionContext{Hostname: "WIN-TEST", Username: "tester"},
		Registry:         reg,
		Engine:           assessment.NewEngine(),
		ReportBaseDir:    reportDir,
		In:               strings.NewReader("1\n"),
		Out:              &out,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	paths, err := filepath.Glob(filepath.Join(reportDir, "WIN-TEST", "*", "report.json"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("expected a report after partial collection, paths=%v err=%v", paths, err)
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var report model.Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if len(report.Errors) != 1 || report.Errors[0].Code != "ACCESS_DENIED" || report.CollectionSummary.CollectorsFailed != 1 {
		t.Fatalf("expected partial collection limitation in report, got %+v", report)
	}
}

type failingCollector struct{}

func (failingCollector) ID() string         { return "host.partial" }
func (failingCollector) Name() string       { return "Partial Host Collector" }
func (failingCollector) Phase() model.Phase { return model.PhaseHostEnum }
func (failingCollector) Run(context.Context, collector.Config) collector.Result {
	return collector.Result{ItemCounts: map[string]int{"items": 1}, Errors: []model.CollectionError{{Collector: "host.partial", Code: "ACCESS_DENIED", Message: "one field was unavailable"}}}
}

type scopeCaptureCollector struct {
	onRun func(map[string]string)
}

func (s scopeCaptureCollector) ID() string         { return "ad.scope" }
func (s scopeCaptureCollector) Name() string       { return "AD Scope" }
func (s scopeCaptureCollector) Phase() model.Phase { return model.PhaseADEnum }
func (s scopeCaptureCollector) Run(ctx context.Context, cfg collector.Config) collector.Result {
	if s.onRun != nil {
		s.onRun(cfg.Scope)
	}
	return collector.Result{}
}
