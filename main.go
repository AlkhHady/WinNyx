package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/AlkhHady/WinNyx/internal/app"
	"github.com/AlkhHady/WinNyx/internal/assessment"
	"github.com/AlkhHady/WinNyx/internal/collector"
	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

var (
	version   = "0.1.0"
	author    = "Alkhalifi Zikri Hady"
	githubURL = "https://github.com/AlkhHady"
	copyright = "Copyright (c) 2026 AlkhHady"
)

func main() {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "WinNyx does not accept command-line arguments or flags. Run WinNyx.exe directly.")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reg := collector.NewRegistry()
	collector.RegisterHostCollectors(reg)
	collector.RegisterPrivEscCollectors(reg)
	collector.RegisterDirectoryCollectors(reg)
	collector.RegisterADAssessmentCollectors(reg)

	eng := assessment.NewEngine()
	assessment.RegisterHostRules(eng)
	assessment.RegisterPrivEscRules(eng)
	assessment.RegisterDirectoryRules(eng)

	opts := app.Options{
		Metadata: model.BuildMetadata{
			ToolName:  "WinNyx",
			Version:   version,
			Author:    author,
			GitHubURL: githubURL,
			Copyright: copyright,
		},
		ExecutionContext: platform.CurrentExecutionContext(),
		Registry:         reg,
		Engine:           eng,
		ReportBaseDir:    "reports",
		UseColor:         platform.EnableVirtualTerminal(),
		In:               os.Stdin,
		Out:              os.Stdout,
		ErrOut:           os.Stderr,
	}

	if err := app.Run(ctx, opts); err != nil {
		fmt.Fprintf(os.Stderr, "[-] WinNyx failed: %v\n", err)
		os.Exit(1)
	}
}
