package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func TestWriteReportJSONHTMLRedactionAndDirectoryLayout(t *testing.T) {
	baseDir := t.TempDir()
	ts := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)

	rep := model.Report{
		Metadata: model.ReportMetadata{
			BuildMetadata: model.BuildMetadata{
				ToolName:  "WinNyx",
				Version:   "0.1.0",
				Author:    "Alkhalifi Zikri Hady",
				GitHubURL: "https://github.com/AlkhHady",
				Copyright: "Copyright (c) 2026 AlkhHady",
			},
			GeneratedAt: ts,
			DurationMs:  120,
			PhaseID:     int(model.PhaseHostEnum),
			PhaseName:   model.PhaseHostEnum.String(),
			ExecutionContext: model.ExecutionContext{
				Hostname: "LAB/WIN10:01",
				Username: "analyst",
				OS:       "windows",
				Arch:     "amd64",
			},
		},
		CollectionSummary: model.CollectionSummary{
			CollectorsRun:       1,
			CollectorsSucceeded: 1,
			ItemCounts:          map[string]int{"services": 3},
		},
		Directory: &model.DirectoryData{
			Metadata: model.DirectoryCollectionMetadata{DomainController: "dc01.corp.local", SearchBase: "DC=corp,DC=local"},
			Domain:   &model.DomainInfo{DNSName: "corp.local", DomainSID: "S-1-5-21-1-2-3", DomainFunctionalLevel: "7"},
			Users:    []model.ADUser{{SAMAccountName: "analyst"}},
			Groups:   []model.ADGroup{{Name: "Operators", Description: "rotation secret=GroupSecret987"}},
		},
		Host: &model.HostData{Services: []model.ServiceInfo{{Name: "Demo", BinaryPath: `C:\Demo\svc.exe password=ServiceSecret456`}}},
		FindingsSummary: model.FindingsSummary{
			Total: 1,
			BySeverity: map[model.Severity]int{
				model.SeverityHigh: 1,
			},
		},
		Findings: []model.Finding{{
			ID:               "HOST-001",
			Title:            "Sample <script>alert(1)</script> Finding",
			Category:         "Configuration",
			Severity:         model.SeverityHigh,
			Confidence:       model.ConfidenceHigh,
			Description:      "Service argument contains password=SuperSecret123!",
			AffectedObject:   `C:\Svc\app.exe`,
			Evidence:         []string{"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"},
			SecurityImpact:   "Exposure risk",
			Recommendation:   "Remove plaintext credentials",
			ValidationStatus: model.StatusConfirmed,
		}},
		Errors: []model.CollectionError{{
			Collector: "host.defender",
			Code:      "ACCESS_DENIED",
			Message:   "denied token=secret_abc",
			Timestamp: ts,
		}},
	}

	paths1, err := Write(baseDir, rep)
	if err != nil {
		t.Fatalf("first Write failed: %v", err)
	}
	paths2, err := Write(baseDir, rep)
	if err != nil {
		t.Fatalf("second Write (collision) failed: %v", err)
	}
	if paths1.Directory == paths2.Directory {
		t.Fatalf("expected unique directories on same-second collision, both were %s", paths1.Directory)
	}
	if !strings.Contains(filepath.ToSlash(paths1.Directory), "LAB_WIN10_01/") {
		t.Fatalf("expected sanitized hostname directory, got %s", paths1.Directory)
	}

	jsonBytes, err := os.ReadFile(paths1.JSONPath)
	if err != nil {
		t.Fatalf("read json: %v", err)
	}
	jsonStr := string(jsonBytes)
	if strings.Contains(jsonStr, "SuperSecret123!") || strings.Contains(jsonStr, "eyJhbGciOiJIUzI1NiJ9") || strings.Contains(jsonStr, "secret_abc") || strings.Contains(jsonStr, "GroupSecret987") || strings.Contains(jsonStr, "ServiceSecret456") {
		t.Fatalf("secret leaked into JSON report: %s", jsonStr)
	}
	if !strings.Contains(rep.Host.Services[0].BinaryPath, "ServiceSecret456") || !strings.Contains(rep.Directory.Groups[0].Description, "GroupSecret987") {
		t.Fatal("RedactReport modified the source report")
	}

	var decoded model.Report
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if decoded.Findings[0].ID != "HOST-001" {
		t.Fatalf("unexpected decoded finding: %+v", decoded.Findings[0])
	}

	htmlBytes, err := os.ReadFile(paths1.HTMLPath)
	if err != nil {
		t.Fatalf("read html: %v", err)
	}
	htmlStr := string(htmlBytes)
	if strings.Contains(htmlStr, "<script>alert(1)</script>") {
		t.Fatalf("unescaped script tag found in HTML report")
	}
	if !strings.Contains(htmlStr, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped HTML title in report")
	}
	if !strings.Contains(htmlStr, "Active Directory Overview") || !strings.Contains(htmlStr, "corp.local") {
		t.Fatalf("expected directory summary in HTML report")
	}
	if strings.Contains(htmlStr, "SuperSecret123!") || strings.Contains(htmlStr, "ServiceSecret456") || strings.Contains(htmlStr, "GroupSecret987") {
		t.Fatalf("secret leaked into HTML report")
	}
}
