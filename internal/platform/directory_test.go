package platform

import (
	"testing"
)

func TestDirectoryDecoders(t *testing.T) {
	sid := string([]byte{1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 42, 0, 0, 0})
	if got := decodeSID(sid); got != "S-1-5-21-42" {
		t.Fatalf("decodeSID() = %q", got)
	}
	if got := domainNameFromDN("DC=corp,DC=example,DC=com"); got != "corp.example.com" {
		t.Fatalf("domainNameFromDN() = %q", got)
	}
	if got := groupScope(-2147483640); got != "Universal" {
		t.Fatalf("groupScope() = %q", got)
	}
	if got := trustDirection(3); got != "Bidirectional" {
		t.Fatalf("trustDirection() = %q", got)
	}
	if got := maxPasswordAgeDays("-864000000000"); got != 1 {
		t.Fatalf("maxPasswordAgeDays() = %d", got)
	}
	links := parseGPOLinks("[LDAP://CN={A},CN=Policies,DC=corp,DC=local;0][LDAP://CN={B},CN=Policies,DC=corp,DC=local;2]")
	if len(links) != 2 || links[0] != "CN={A},CN=Policies,DC=corp,DC=local" || links[1] != "CN={B},CN=Policies,DC=corp,DC=local" {
		t.Fatalf("parseGPOLinks() = %#v", links)
	}
	if end, complete, ok := parseMemberRange("member;range=1500-2499"); !ok || complete || end != 2499 {
		t.Fatalf("unexpected ranged member parse: end=%d complete=%t ok=%t", end, complete, ok)
	}
	if _, complete, ok := parseMemberRange("member;range=2500-*"); !ok || !complete {
		t.Fatalf("expected final member range to be complete, got complete=%t ok=%t", complete, ok)
	}
	if got := windowsFileTime("0", "Never"); got != "Never" {
		t.Fatalf("zero FILETIME = %q", got)
	}
	if got := windowsFileTime("116444736000000000", ""); got != "1970-01-01T00:00:00Z" {
		t.Fatalf("epoch FILETIME = %q", got)
	}
}
