package platform

import (
	"regexp"
	"strings"
)

var winEnvPattern = regexp.MustCompile(`%([^%]+)%`)

// ExpandWindowsEnv expands %VAR% placeholders using a case-insensitive lookup map.
func ExpandWindowsEnv(raw string, env map[string]string) string {
	if raw == "" || len(env) == 0 {
		return raw
	}
	lower := make(map[string]string, len(env))
	for k, v := range env {
		lower[strings.ToLower(k)] = v
	}
	return winEnvPattern.ReplaceAllStringFunc(raw, func(match string) string {
		key := strings.ToLower(match[1 : len(match)-1])
		if val, ok := lower[key]; ok {
			return val
		}
		return match
	})
}

// ExtractWindowsExecutable extracts the binary path from a Windows command line
// and reports whether an unquoted path with spaces could expose hijack candidates.
func ExtractWindowsExecutable(raw string, env map[string]string, exists func(string) bool) (exePath string, unquotedWithSpaces bool, candidates []string) {
	trimmed := strings.TrimSpace(ExpandWindowsEnv(raw, env))
	if trimmed == "" {
		return "", false, nil
	}

	if strings.HasPrefix(trimmed, `"`) {
		if end := strings.Index(trimmed[1:], `"`); end >= 0 {
			return trimmed[1 : 1+end], false, nil
		}
		return strings.TrimPrefix(trimmed, `"`), false, nil
	}

	// Unquoted command line: strip arguments by matching known executable extensions first,
	// or probing filesystem prefixes when available.
	lower := strings.ToLower(trimmed)
	for _, ext := range []string{".exe", ".bat", ".cmd", ".ps1", ".vbs", ".msc"} {
		searchFrom := 0
		for {
			idx := strings.Index(lower[searchFrom:], ext)
			if idx < 0 {
				break
			}
			end := searchFrom + idx + len(ext)
			if end == len(trimmed) || trimmed[end] == ' ' || trimmed[end] == '\t' {
				candidate := trimmed[:end]
				if exists == nil || exists(candidate) {
					exePath = candidate
					break
				}
				if exePath == "" {
					exePath = candidate
				}
			}
			searchFrom = end
		}
		if exePath != "" && (exists == nil || exists(exePath)) {
			break
		}
	}

	if exePath == "" {
		if sp := strings.IndexAny(trimmed, " \t"); sp >= 0 {
			exePath = trimmed[:sp]
		} else {
			exePath = trimmed
		}
	}

	// Only paths containing spaces before the final separator are vulnerable to unquoted path hijacking.
	if strings.Contains(exePath, " ") && strings.ContainsAny(exePath, `\/`) {
		unquotedWithSpaces = true
		candidates = unquotedHijackCandidates(exePath)
	}

	return exePath, unquotedWithSpaces, candidates
}

func unquotedHijackCandidates(exePath string) []string {
	var out []string
	for i := 0; i < len(exePath); i++ {
		if exePath[i] == ' ' {
			prefix := exePath[:i]
			if strings.ContainsAny(prefix, `\/`) {
				out = append(out, prefix+".exe")
			}
		}
	}
	return out
}
