package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/AlkhHady/WinNyx/internal/assessment"
	"github.com/AlkhHady/WinNyx/internal/model"
)

// OutputPaths records the filesystem paths of generated report artifacts.
type OutputPaths struct {
	Directory string
	JSONPath  string
	HTMLPath  string
}

var (
	secretKVPattern  = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|apikey|api_key|access_key|private_key)\s*([:=])\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	bearerPattern    = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*`)
	unsafePathChars  = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	compiledHTMLTmpl = template.Must(template.New("report").Parse(htmlReportTemplate))
)

// Write sanitizes sensitive values, creates a timestamped output directory,
// and writes both report.json and report.html.
func Write(baseDir string, r model.Report) (OutputPaths, error) {
	if strings.TrimSpace(baseDir) == "" {
		baseDir = "reports"
	}

	safeReport := RedactReport(r)
	timestamp := safeReport.Metadata.GeneratedAt
	if timestamp.IsZero() {
		timestamp = time.Now().UTC()
	}

	outDir, err := createTimestampDir(baseDir, safeReport.Metadata.ExecutionContext.Hostname, timestamp)
	if err != nil {
		return OutputPaths{}, err
	}

	jsonPath := filepath.Join(outDir, "report.json")
	htmlPath := filepath.Join(outDir, "report.html")

	jsonBytes, err := json.MarshalIndent(safeReport, "", "  ")
	if err != nil {
		return OutputPaths{}, fmt.Errorf("marshal json report: %w", err)
	}
	jsonBytes = append(jsonBytes, '\n')
	if err := os.WriteFile(jsonPath, jsonBytes, 0o600); err != nil {
		return OutputPaths{}, fmt.Errorf("write json report: %w", err)
	}

	if err := writeHTML(htmlPath, safeReport); err != nil {
		return OutputPaths{}, fmt.Errorf("write html report: %w", err)
	}

	return OutputPaths{
		Directory: outDir,
		JSONPath:  jsonPath,
		HTMLPath:  htmlPath,
	}, nil
}

// RedactReport returns a deep copy of r with common credential and token patterns masked.
func RedactReport(r model.Report) model.Report {
	return redactValue(reflect.ValueOf(r)).Interface().(model.Report)
}

func redactValue(value reflect.Value) reflect.Value {
	if !value.IsValid() {
		return value
	}
	switch value.Kind() {
	case reflect.String:
		return reflect.ValueOf(RedactText(value.String())).Convert(value.Type())
	case reflect.Pointer:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.New(value.Type().Elem())
		copy.Elem().Set(redactValue(value.Elem()))
		return copy
	case reflect.Interface:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.New(value.Type()).Elem()
		copy.Set(redactValue(value.Elem()))
		return copy
	case reflect.Struct:
		copy := reflect.New(value.Type()).Elem()
		copy.Set(value)
		for i := 0; i < value.NumField(); i++ {
			if value.Type().Field(i).PkgPath == "" && copy.Field(i).CanSet() {
				copy.Field(i).Set(redactValue(value.Field(i)))
			}
		}
		return copy
	case reflect.Slice:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for i := 0; i < value.Len(); i++ {
			copy.Index(i).Set(redactValue(value.Index(i)))
		}
		return copy
	case reflect.Array:
		copy := reflect.New(value.Type()).Elem()
		for i := 0; i < value.Len(); i++ {
			copy.Index(i).Set(redactValue(value.Index(i)))
		}
		return copy
	case reflect.Map:
		if value.IsNil() {
			return reflect.Zero(value.Type())
		}
		copy := reflect.MakeMapWithSize(value.Type(), value.Len())
		iter := value.MapRange()
		for iter.Next() {
			key := iter.Key()
			if key.Kind() == reflect.String {
				key = reflect.ValueOf(RedactText(key.String())).Convert(key.Type())
			}
			copy.SetMapIndex(key, redactValue(iter.Value()))
		}
		return copy
	default:
		return value
	}
}

// RedactText masks credential-like key/value pairs and bearer tokens in free text.
func RedactText(s string) string {
	if s == "" {
		return s
	}
	masked := secretKVPattern.ReplaceAllString(s, `$1$2[REDACTED]`)
	masked = bearerPattern.ReplaceAllString(masked, `$1[REDACTED]`)
	return masked
}

func createTimestampDir(baseDir, hostname string, ts time.Time) (string, error) {
	safeHost := sanitizeHostname(hostname)
	stamp := ts.Local().Format("2006-01-02_150405")
	parent := filepath.Join(baseDir, safeHost)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return "", fmt.Errorf("create report host directory: %w", err)
	}

	candidate := filepath.Join(parent, stamp)
	for i := 0; i < 100; i++ {
		dir := candidate
		if i > 0 {
			dir = fmt.Sprintf("%s_%02d", candidate, i)
		}
		err := os.Mkdir(dir, 0o750)
		if err == nil {
			return dir, nil
		}
		if !os.IsExist(err) {
			return "", fmt.Errorf("create report run directory: %w", err)
		}
	}
	return "", fmt.Errorf("failed to allocate unique report directory under %s", parent)
}

func sanitizeHostname(hostname string) string {
	cleaned := strings.TrimSpace(hostname)
	cleaned = unsafePathChars.ReplaceAllString(cleaned, "_")
	cleaned = strings.Trim(cleaned, "._-")
	if cleaned == "" {
		return "UNKNOWN_HOST"
	}
	return cleaned
}

type htmlViewData struct {
	Report       model.Report
	Groups       []model.SeverityGroup
	GeneratedStr string
	DurationStr  string
	SeverityList []model.Severity
}

func writeHTML(path string, r model.Report) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}

	data := htmlViewData{
		Report:       r,
		Groups:       assessment.GroupBySeverity(r.Findings),
		GeneratedStr: r.Metadata.GeneratedAt.Local().Format("2006-01-02 15:04:05 MST"),
		DurationStr:  (time.Duration(r.Metadata.DurationMs) * time.Millisecond).String(),
		SeverityList: model.AllSeverities(),
	}

	execErr := compiledHTMLTmpl.Execute(f, data)
	closeErr := f.Close()
	if execErr != nil {
		return execErr
	}
	return closeErr
}
