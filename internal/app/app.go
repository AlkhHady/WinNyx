package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/AlkhHady/WinNyx/internal/assessment"
	"github.com/AlkhHady/WinNyx/internal/collector"
	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/report"
)

// Options configures an interactive WinNyx CLI session.
type Options struct {
	Metadata         model.BuildMetadata
	ExecutionContext model.ExecutionContext
	Registry         *collector.Registry
	Engine           *assessment.Engine
	ReportBaseDir    string
	UseColor         bool
	CollectorConfig  collector.Config
	In               io.Reader
	Out              io.Writer
	ErrOut           io.Writer
}

// Run executes a single interactive WinNyx session:
// displays the banner and phase menu, runs the selected phase, automatically performs
// security analysis and reporting, and exits.
func Run(ctx context.Context, opts Options) error {
	if opts.Registry == nil {
		return errors.New("collector registry is required")
	}
	if opts.Engine == nil {
		return errors.New("assessment engine is required")
	}
	if opts.In == nil || opts.Out == nil {
		return errors.New("input and output streams are required")
	}
	if opts.ErrOut == nil {
		opts.ErrOut = opts.Out
	}
	if strings.TrimSpace(opts.ReportBaseDir) == "" {
		opts.ReportBaseDir = "reports"
	}

	p := palette{enabled: opts.UseColor}
	RenderBanner(opts.Out, opts.Metadata, opts.UseColor)
	renderMenu(opts.Out, opts.ExecutionContext, p)

	reader := bufio.NewReader(opts.In)
	phase, ok, err := promptPhaseSelection(ctx, reader, opts.Out, p)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(opts.Out, p.dim("[*] Session closed."))
		return nil
	}

	cfg := opts.CollectorConfig
	if phase == model.PhaseADEnum || phase == model.PhaseADAssess {
		scope, ok, err := promptADScope(ctx, reader, opts.Out, p)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(opts.Out, p.dim("[*] Session cancelled."))
			return nil
		}
		cfg.Scope = scope
	}

	fmt.Fprintf(opts.Out, "\n%s Starting Phase %d: %s\n", p.cyan("[*]"), int(phase), phase.String())

	snap, err := opts.Registry.RunPhase(ctx, phase, cfg, opts.ExecutionContext, func(ev collector.ProgressEvent) {
		switch ev.Stage {
		case "started":
			fmt.Fprintf(opts.Out, "    %s Running %s...\n", p.dim("[+]"), ev.CollectorName)
		case "completed":
			fmt.Fprintf(opts.Out, "    %s Completed %s (%d/%d)\n", p.green("[ok]"), ev.CollectorName, ev.Completed, ev.Total)
		case "completed_with_errors":
			fmt.Fprintf(opts.Out, "    %s Completed %s with %d error(s) (%d/%d)\n", p.yellow("[!]"), ev.CollectorName, ev.ErrorCount, ev.Completed, ev.Total)
		case "detail":
			fmt.Fprintf(opts.Out, "       %s\n", p.dim(ev.Detail))
		}
	})
	if err != nil {
		return fmt.Errorf("execute phase %s: %w", phase.String(), err)
	}

	fmt.Fprintf(opts.Out, "%s Running Security Analysis & Reporting...\n", p.cyan("[*]"))
	rep := opts.Engine.Analyze(opts.Metadata, snap)

	paths, err := report.Write(opts.ReportBaseDir, rep)
	if err != nil {
		return fmt.Errorf("write reports: %w", err)
	}

	printSummary(opts.Out, rep, paths, p)
	return nil
}

func promptPhaseSelection(ctx context.Context, r *bufio.Reader, w io.Writer, p palette) (model.Phase, bool, error) {
	for {
		if ctx.Err() != nil {
			return 0, false, nil
		}

		fmt.Fprint(w, p.purple("[nyx]> "))
		line, err := readLine(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Fprintln(w)
				return 0, false, nil
			}
			return 0, false, err
		}

		choice := strings.TrimSpace(line)
		if choice == "0" {
			return 0, false, nil
		}
		if phase, valid := model.ParsePhase(choice); valid {
			return phase, true, nil
		}
		fmt.Fprintf(w, "%s Invalid selection %q. Enter 1, 2, 3, 4, or 0 to exit.\n", p.red("[-]"), choice)
	}
}

func promptADScope(ctx context.Context, r *bufio.Reader, w io.Writer, p palette) (map[string]string, bool, error) {
	scope := make(map[string]string)

	dc, ok, err := promptOptionalValue(ctx, r, w, p, "Domain Controller hostname (Enter for auto-discovery)")
	if err != nil || !ok {
		return nil, ok, err
	}
	if dc != "" {
		scope["dc"] = dc
	}

	baseDN, ok, err := promptOptionalValue(ctx, r, w, p, "LDAP Search Base DN (Enter for default naming context)")
	if err != nil || !ok {
		return nil, ok, err
	}
	if baseDN != "" {
		scope["base_dn"] = baseDN
	}

	return scope, true, nil
}

func promptOptionalValue(ctx context.Context, r *bufio.Reader, w io.Writer, p palette, label string) (string, bool, error) {
	if ctx.Err() != nil {
		return "", false, nil
	}
	fmt.Fprintf(w, "   %s\n", p.dim(label))
	fmt.Fprint(w, p.purple("[nyx]> "))
	line, err := readLine(r)
	if err != nil {
		if errors.Is(err, io.EOF) {
			fmt.Fprintln(w)
			return "", false, nil
		}
		return "", false, err
	}
	return strings.TrimSpace(line), true, nil
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil && len(line) > 0 && errors.Is(err, io.EOF) {
		return line, nil
	}
	return line, err
}

func printSummary(w io.Writer, rep model.Report, paths report.OutputPaths, p palette) {
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s Assessment complete (%s)\n", p.green("[+]"), rep.Metadata.PhaseName)
	fmt.Fprintf(w, "    Collectors : %d run, %d succeeded, %d with errors\n",
		rep.CollectionSummary.CollectorsRun,
		rep.CollectionSummary.CollectorsSucceeded,
		rep.CollectionSummary.CollectorsFailed,
	)
	fmt.Fprintf(w, "    Findings   : %d total (Critical: %d, High: %d, Medium: %d, Low: %d, Info: %d)\n",
		rep.FindingsSummary.Total,
		rep.FindingsSummary.BySeverity[model.SeverityCritical],
		rep.FindingsSummary.BySeverity[model.SeverityHigh],
		rep.FindingsSummary.BySeverity[model.SeverityMedium],
		rep.FindingsSummary.BySeverity[model.SeverityLow],
		rep.FindingsSummary.BySeverity[model.SeverityInformational],
	)
	if len(rep.Errors) > 0 {
		fmt.Fprintf(w, "    %s %d collection error(s)/limitation(s) recorded in report.\n", p.yellow("[!]"), len(rep.Errors))
	}
	fmt.Fprintf(w, "    JSON Report: %s\n", paths.JSONPath)
	fmt.Fprintf(w, "    HTML Report: %s\n", paths.HTMLPath)
}
