package app

import (
	"fmt"
	"io"
	"strings"

	"github.com/AlkhHady/WinNyx/internal/model"
)

type palette struct {
	enabled bool
}

func (p palette) wrap(code, text string) string {
	if !p.enabled {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (p palette) purple(text string) string { return p.wrap("1;38;2;92;45;145", text) }
func (p palette) blue(text string) string   { return p.wrap("1;38;2;0;120;212", text) }
func (p palette) cyan(text string) string   { return p.wrap("36", text) }
func (p palette) green(text string) string  { return p.wrap("32", text) }
func (p palette) yellow(text string) string { return p.wrap("33", text) }
func (p palette) red(text string) string    { return p.wrap("31", text) }
func (p palette) dim(text string) string    { return p.wrap("2", text) }
func (p palette) bold(text string) string   { return p.wrap("1", text) }

// RenderBanner writes the WinNyx header banner with configurable build metadata.
func RenderBanner(w io.Writer, meta model.BuildMetadata, useColor bool) {
	p := palette{enabled: useColor}

	lines := []struct {
		text string
		logo string
	}{
		{`   __        ___       _   _            `, ``},
		{`   \ \      / (_)_ __ | \ | |_   ___  __`, `    ▄▄  ▄▄`},
		{`    \ \ /\ / /| | '_ \|  \| | | | \ \/ /`, `    ▀▀  ▀▀`},
		{`     \ V  V / | | | | | |\  | |_| |>  < `, ``},
		{`      \_/\_/  |_|_| |_|_| \_|\__, /_/\_\`, ``},
		{`                             |___/      `, ``},
	}

	fmt.Fprintln(w)
	for _, l := range lines {
		if l.logo != "" {
			fmt.Fprintf(w, "%s%s\n", p.purple(l.text), p.blue(l.logo))
		} else {
			fmt.Fprintln(w, p.purple(l.text))
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "   %s\n\n", p.bold("Windows Harvesting & Security Assessment"))
	fmt.Fprintf(w, "   %-10s : %s\n", p.dim("Version"), meta.Version)
	fmt.Fprintf(w, "   %-10s : %s\n", p.dim("Author"), meta.Author)
	fmt.Fprintf(w, "   %-10s : %s\n", p.dim("GitHub"), meta.GitHubURL)
	fmt.Fprintf(w, "   %-10s : %s\n", p.dim("Copyright"), meta.Copyright)
	fmt.Fprintln(w)
}

func renderMenu(w io.Writer, execCtx model.ExecutionContext, p palette) {
	userDisplay := execCtx.Username
	if execCtx.Domain != "" {
		userDisplay = execCtx.Domain + `\` + execCtx.Username
	}
	ctxSummary := fmt.Sprintf("%s | %s | Elevated: %t", execCtx.Hostname, userDisplay, execCtx.Elevated)
	if execCtx.IntegrityLevel != "" {
		ctxSummary += " | Integrity: " + execCtx.IntegrityLevel
	}

	fmt.Fprintf(w, "   %s %s\n", p.dim("Context:"), ctxSummary)
	fmt.Fprintln(w, "   "+p.dim(strings.Repeat("-", 68)))
	for _, phase := range model.AllPhases() {
		fmt.Fprintf(w, "   %s %s\n", p.blue(fmt.Sprintf("[%d]", int(phase))), p.bold(phase.String()))
		fmt.Fprintf(w, "       %s\n", p.dim(phase.Description()))
	}
	fmt.Fprintf(w, "   %s %s\n", p.blue("[0]"), "Exit")
	fmt.Fprintln(w)
}
