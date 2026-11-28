package powershell

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/backend"
)

type fakeWaiter struct{}

func (fakeWaiter) Wait() error { return nil }

// fakeBackend hands out canned pipes.
type fakeBackend struct {
	stdout, stderr io.Reader
	stdin          *bytes.Buffer
}

func (f *fakeBackend) StartProcess(string, ...string) (backend.Waiter, io.Writer, io.Reader, io.Reader, error) {
	return fakeWaiter{}, f.stdin, f.stdout, f.stderr, nil
}

func execWithTimeout(t *testing.T, sh Shell, cmd string) (string, string, error) {
	t.Helper()
	type result struct {
		out, errout string
		err         error
	}
	ch := make(chan result, 1)
	go func() {
		o, e, err := sh.Execute(cmd)
		ch <- result{o, e, err}
	}()
	select {
	case r := <-ch:
		return r.out, r.errout, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("Execute() hung")
		return "", "", nil
	}
}

// If PowerShell exits (or the pipe breaks) before the end-of-output marker
// arrives, Execute() used to block forever. It must return an error.
func TestExecute_PowerShellDiesDoesNotHang(t *testing.T) {
	fb := &fakeBackend{
		stdout: strings.NewReader(""), // immediate EOF
		stderr: strings.NewReader(""),
		stdin:  &bytes.Buffer{},
	}
	sh, err := New(fb)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = execWithTimeout(t, sh, "Get-Date")
	if err == nil {
		t.Fatal("expected an error when the pipes close early")
	}
	if !strings.Contains(err.Error(), "lost connection") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestExecute_ClosedShell(t *testing.T) {
	s := &shell{}
	if _, _, err := s.Execute("x"); err == nil {
		t.Fatal("expected error from closed shell")
	}
}

func TestExecutable(t *testing.T) {
	got := Executable()
	if got != "powershell.exe" && got != "pwsh" {
		t.Errorf("Executable() = %q", got)
	}
}

// streamReader returns everything before the boundary, and strips the marker.
func TestStreamReader(t *testing.T) {
	var out string
	err := streamReader(strings.NewReader("hello\r\nworld\r\n$BND$\r\n"), "$BND$", &out)
	if err != nil {
		t.Fatal(err)
	}
	if out != "hello\r\nworld\r\n" {
		t.Errorf("out = %q", out)
	}
}
