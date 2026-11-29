package platform

import "testing"

func TestExtractWindowsExecutable(t *testing.T) {
	env := map[string]string{
		"SystemRoot":   `C:\Windows`,
		"ProgramFiles": `C:\Program Files`,
	}

	exe, unquoted, cands := ExtractWindowsExecutable(`"C:\Program Files\My App\svc.exe" -k netsvcs`, env, nil)
	if exe != `C:\Program Files\My App\svc.exe` || unquoted || len(cands) != 0 {
		t.Fatalf("unexpected quoted result: exe=%q unquoted=%t cands=%v", exe, unquoted, cands)
	}

	exe, unquoted, cands = ExtractWindowsExecutable(`C:\Program Files\Vendor App\service.exe --port 8080`, env, nil)
	if exe != `C:\Program Files\Vendor App\service.exe` || !unquoted {
		t.Fatalf("unexpected unquoted result: exe=%q unquoted=%t", exe, unquoted)
	}
	if len(cands) != 2 || cands[0] != `C:\Program.exe` || cands[1] != `C:\Program Files\Vendor.exe` {
		t.Fatalf("unexpected hijack candidates: %v", cands)
	}

	exe, unquoted, cands = ExtractWindowsExecutable(`%SystemRoot%\System32\svchost.exe -k LocalService`, env, nil)
	if exe != `C:\Windows\System32\svchost.exe` || unquoted || len(cands) != 0 {
		t.Fatalf("unexpected env path result: exe=%q unquoted=%t cands=%v", exe, unquoted, cands)
	}
}
