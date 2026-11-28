package middleware

import (
	"strings"
	"testing"
)

type recordingUpstream struct{ cmds []string }

func (r *recordingUpstream) Execute(cmd string) (string, string, error) {
	r.cmds = append(r.cmds, cmd)
	return "", "", nil
}
func (r *recordingUpstream) Exit() {}

// A line break inside "Invoke-Command -Script {...}" makes PowerShell wait for
// more input on stdin, so the caller hangs forever. This was why MSDNS
// "pssession" never worked (issues #2621, #2689).
func TestSessionExecute_Newlines(t *testing.T) {
	tests := []struct {
		name    string
		cmd     string
		want    string // command expected inside the script block; "" means must error
		wantErr bool
	}{
		{name: "plain", cmd: "Get-Date", want: "Get-Date"},
		{name: "surrounding CRLF is trimmed", cmd: "\n\rGet-Date\n\r", want: "Get-Date"},
		{name: "surrounding LF is trimmed", cmd: "\nGet-Date\n", want: "Get-Date"},
		{name: "embedded newline fails fast", cmd: "Get-Date\nGet-Host", wantErr: true},
		{name: "embedded CR fails fast", cmd: "Get-Date\rGet-Host", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := &recordingUpstream{}
			s := &session{upstream: up, name: "goSess1"}
			_, _, err := s.Execute(tt.cmd)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				if len(up.cmds) != 0 {
					t.Fatalf("command must not be sent: %q", up.cmds)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "Invoke-Command -Session $goSess1 -Script {" + tt.want + "}"
			if len(up.cmds) != 1 || up.cmds[0] != want {
				t.Errorf("sent %q, want %q", up.cmds, want)
			}
			if strings.ContainsAny(up.cmds[0], "\r\n") {
				t.Errorf("sent command contains a line break: %q", up.cmds[0])
			}
		})
	}
}

// Exit must remove the remote session; Disconnect-PSSession left it running
// on the server.
func TestSessionExit_RemovesSession(t *testing.T) {
	up := &recordingUpstream{}
	s := &session{upstream: up, name: "goSess1"}
	s.Exit()
	if len(up.cmds) != 1 || up.cmds[0] != "Remove-PSSession -Session $goSess1" {
		t.Errorf("sent %q", up.cmds)
	}
}
