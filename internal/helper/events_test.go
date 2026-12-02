package helper

import "testing"

func TestParseJournalAuthEvent(t *testing.T) {
	line := `{"__CURSOR":"cursor-1","__REALTIME_TIMESTAMP":"1764220800000000","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for invalid user admin from 192.0.2.10 port 2222 ssh2"}`
	event, ok := parseJournalEvent(line)
	if !ok {
		t.Fatal("expected auth event")
	}
	if event.EventID != "cursor-1" || event.Category != "auth_failure" || event.Severity != "critical" {
		t.Fatalf("unexpected event: %+v", event)
	}
	if event.Username != "admin" || event.RemoteIP != "192.0.2.10" {
		t.Fatalf("identity not extracted: %+v", event)
	}
	if event.OccurredAt == "" {
		t.Fatal("expected timestamp")
	}
}

func TestParseJournalServiceAndOOMEvents(t *testing.T) {
	serviceLine := `{"__CURSOR":"cursor-service","__REALTIME_TIMESTAMP":"1764220800000000","_SYSTEMD_UNIT":"nginx.service","MESSAGE":"nginx.service: Failed with result 'exit-code'."}`
	event, ok := parseJournalEvent(serviceLine)
	if !ok || event.Category != "service_failure" || event.Severity != "critical" {
		t.Fatalf("unexpected service event: %+v", event)
	}

	oomLine := `{"__CURSOR":"cursor-oom","__REALTIME_TIMESTAMP":"1764220800000000","_TRANSPORT":"kernel","MESSAGE":"Out of memory: Killed process 1234 (node)"}`
	event, ok = parseJournalEvent(oomLine)
	if !ok || event.Category != "oom" || event.Severity != "critical" {
		t.Fatalf("unexpected OOM event: %+v", event)
	}
}

func TestEventIdentityFormats(t *testing.T) {
	tests := []struct {
		message string
		user    string
		ip      string
	}{
		{
			"2026-12-02T04:35:25.680332+00:00 jump sshd-session[1369748]: Connection closed by invalid user evoow 35.210.252.214 port 49588 [preauth]",
			"evoow", "35.210.252.214",
		},
		{"Invalid user admin from 192.0.2.10 port 22", "admin", "192.0.2.10"},
		{"Connection closed by 198.51.100.9 port 22 [preauth]", "", "198.51.100.9"},
		{"Connection closed by authenticating user root 198.51.100.10 port 22 [preauth]", "root", "198.51.100.10"},
		{"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5 user=root", "root", "203.0.113.5"},
		{"pam_unix(sudo:auth): authentication failure; logname=roger uid=1000 euid=0 tty=/dev/pts/0 ruser=roger rhost= user=roger", "roger", ""},
	}
	for _, test := range tests {
		user, ip := EventIdentity(test.message)
		if user != test.user || ip != test.ip {
			t.Fatalf("%q: got user=%q ip=%q, want user=%q ip=%q", test.message, user, ip, test.user, test.ip)
		}
	}
}

func TestParseJournalConnectionClosedAuthEvent(t *testing.T) {
	line := `{"__CURSOR":"cursor-closed","__REALTIME_TIMESTAMP":"1764640525000000","_SYSTEMD_UNIT":"ssh.service","SYSLOG_IDENTIFIER":"sshd-session","MESSAGE":"Connection closed by invalid user evoow 35.210.252.214 port 49588 [preauth]"}`
	event, ok := parseJournalEvent(line)
	if !ok {
		t.Fatal("expected connection-closed auth event")
	}
	if event.Category != "auth_failure" || event.Severity != "critical" {
		t.Fatalf("unexpected classification: %+v", event)
	}
	if event.Username != "evoow" || event.RemoteIP != "35.210.252.214" {
		t.Fatalf("identity not extracted: %+v", event)
	}
}

func TestParseJournalIgnoresNoise(t *testing.T) {
	line := `{"__CURSOR":"cursor-noise","__REALTIME_TIMESTAMP":"1764220800000000","_SYSTEMD_UNIT":"cron.service","MESSAGE":"pam_unix(cron:session): session opened"}`
	if _, ok := parseJournalEvent(line); ok {
		t.Fatal("expected informational log to be ignored")
	}
}
