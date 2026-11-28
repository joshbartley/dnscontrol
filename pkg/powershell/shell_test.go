package powershell

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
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

// fakePowerShell emulates the protocol Execute speaks: for each line on
// stdin it echoes the command text and then the two boundary markers.
// Output is written in small chunks, like a real pipe.
type fakePowerShell struct {
	stdinW           io.Writer
	stdoutR, stderrR io.Reader
}

var fakeLineRE = regexp.MustCompile(`^(.*); echo '(\$gorilla[0-9a-f]+\$)'; \[Console\]::Error\.WriteLine\('(\$gorilla[0-9a-f]+\$)'\)$`)

func newFakePowerShell(t *testing.T) *fakePowerShell {
	// OS pipes are buffered like the pipes of a real process.
	mk := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	inR, inW := mk()
	outR, outW := mk()
	errR, errW := mk()
	f := &fakePowerShell{stdinW: inW, stdoutR: outR, stderrR: errR}
	go func() {
		sc := bufio.NewScanner(inR)
		for sc.Scan() {
			m := fakeLineRE.FindStringSubmatch(strings.TrimSuffix(sc.Text(), "\r"))
			if m == nil {
				continue
			}
			out := "out:" + m[1] + "\r\n" + m[2] + "\r\n"
			for i := 0; i < len(out); i += 7 {
				_, _ = outW.Write([]byte(out[i:min(i+7, len(out))]))
			}
			_, _ = errW.Write([]byte(m[3] + "\r\n"))
		}
		outW.Close()
		errW.Close()
	}()
	return f
}

func (f *fakePowerShell) StartProcess(string, ...string) (backend.Waiter, io.Writer, io.Reader, io.Reader, error) {
	return fakeWaiter{}, f.stdinW, f.stdoutR, f.stderrR, nil
}

// DNSControl may call a provider from several goroutines (CanConcur).
// Concurrent Execute calls share one set of pipes; without serialization
// they read each other's output or hang.
func TestExecute_Concurrent(t *testing.T) {
	sh, err := New(newFakePowerShell(t))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 100)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cmd := fmt.Sprintf("cmd-%d", i)
			out, _, err := sh.Execute(cmd)
			if err != nil {
				errs <- err.Error()
			} else if out != "out:"+cmd+"\r\n" {
				errs <- fmt.Sprintf("Execute(%q) got output %q", cmd, out)
			}
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("concurrent Execute() hung")
	}
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// pwsh on Linux/macOS ends lines with LF only. streamReader waited for
// "boundary\r\n" and hung forever there.
func TestStreamReader_LF(t *testing.T) {
	done := make(chan struct{})
	var out string
	var err error
	go func() {
		err = streamReader(io.MultiReader(strings.NewReader("hello\nworld\n$BND$\n"), blockingReader{}), "$BND$", &out)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("streamReader hung on LF line endings")
	}
	if err != nil || out != "hello\nworld\n" {
		t.Errorf("out=%q err=%v", out, err)
	}
}

// blockingReader never returns, like a pipe with no more output yet.
type blockingReader struct{}

func (blockingReader) Read([]byte) (int, error) { select {} }

// A 3000-record zone dump is ~13 MB of JSON. Reading it used to be
// quadratic (a new string per 64-byte read) and took over a minute.
func TestStreamReader_Large(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 1<<20) // 16 MiB
	var out string
	start := time.Now()
	r := io.MultiReader(strings.NewReader(big), strings.NewReader("$BND$\r\n"))
	if err := streamReader(smallReads{r}, "$BND$", &out); err != nil {
		t.Fatal(err)
	}
	if out != big {
		t.Fatalf("got %d bytes, want %d", len(out), len(big))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("streamReader took %v for 16 MiB", d)
	}
}

// smallReads returns at most 4 KiB per Read, like a pipe.
type smallReads struct{ r io.Reader }

func (s smallReads) Read(p []byte) (int, error) {
	if len(p) > 4096 {
		p = p[:4096]
	}
	return s.r.Read(p)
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
