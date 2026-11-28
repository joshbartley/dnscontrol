// Copyright (c) 2017 Gorillalabs. All rights reserved.

package powershell

import (
	"bytes"
	"fmt"
	"io"
	"runtime"
	"sync"

	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/backend"
	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/utils"
)

const newline = "\r\n"

type Shell interface {
	Execute(cmd string) (string, string, error)
	Exit()
}

type shell struct {
	// mu serializes Execute and Exit. There is a single stdin/stdout/stderr,
	// so two commands in flight at once would interleave and each reader
	// could consume the other's output (and then wait forever for its own
	// boundary marker).
	mu     sync.Mutex
	handle backend.Waiter
	stdin  io.Writer
	stdout io.Reader
	stderr io.Reader
}

// Executable returns the name of the PowerShell program to launch.
// Windows PowerShell (powershell.exe) only exists on Windows. Everywhere
// else we use PowerShell Core (pwsh).
func Executable() string {
	if runtime.GOOS == "windows" {
		return "powershell.exe"
	}
	return "pwsh"
}

func New(backend backend.Starter) (Shell, error) {
	handle, stdin, stdout, stderr, err := backend.StartProcess(Executable(), "-NoExit", "-Command", "-")
	if err != nil {
		return nil, err
	}

	return &shell{handle: handle, stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

func (s *shell) Execute(cmd string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.handle == nil {
		return "", "", fmt.Errorf("cannot execute commands on closed shells: %s", cmd)
	}

	outBoundary := createBoundary()
	errBoundary := createBoundary()

	// wrap the command in special markers so we know when to stop reading from the pipes
	full := fmt.Sprintf("%s; echo '%s'; [Console]::Error.WriteLine('%s')%s", cmd, outBoundary, errBoundary, newline)

	_, err := s.stdin.Write([]byte(full))
	if err != nil {
		return "", "", fmt.Errorf("could not send PowerShell command %q: %w", cmd, err)
	}

	// read stdout and stderr
	sout := ""
	serr := ""

	waiter := &sync.WaitGroup{}
	waiter.Add(2)

	var outErr, errErr error
	go func() { defer waiter.Done(); outErr = streamReader(s.stdout, outBoundary, &sout) }()
	go func() { defer waiter.Done(); errErr = streamReader(s.stderr, errBoundary, &serr) }()

	waiter.Wait()

	// If PowerShell died or closed a pipe, we must report it. Previously
	// the reader goroutine exited without signaling and Execute() hung forever.
	if outErr != nil || errErr != nil {
		return sout, serr, fmt.Errorf("lost connection to PowerShell (stdout: %v, stderr: %v) while running: %s", outErr, errErr, cmd)
	}

	if len(serr) > 0 {
		return sout, serr, fmt.Errorf("%s: %s", serr, cmd)
	}

	return sout, serr, nil
}

func (s *shell) Exit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == nil {
		return
	}
	_, _ = s.stdin.Write([]byte("exit" + newline))

	// if it's possible to close stdin, do so (some backends, like the local one,
	// do support it)
	closer, ok := s.stdin.(io.Closer)
	if ok {
		closer.Close()
	}

	_ = s.handle.Wait()

	s.handle = nil
	s.stdin = nil
	s.stdout = nil
	s.stderr = nil
}

func streamReader(stream io.Reader, boundary string, buffer *string) error {
	// Read all output until we have found our boundary token. The output
	// can be many megabytes (a zone dump), so append into one growing
	// buffer: building a new string per 64-byte read was quadratic and took
	// over a minute for a 3000-record zone.
	var output bytes.Buffer
	buf := make([]byte, 64*1024)
	// PowerShell ends lines with CRLF on Windows but with LF elsewhere
	// (pwsh on Linux/macOS); waiting only for CRLF would hang there.
	markers := []string{boundary + "\r\n", boundary + "\n"}

	for {
		read, err := stream.Read(buf)
		if read > 0 {
			output.Write(buf[:read])
			for _, marker := range markers {
				if bytes.HasSuffix(output.Bytes(), []byte(marker)) {
					*buffer = string(output.Bytes()[:output.Len()-len(marker)])
					return nil
				}
			}
		}
		if err != nil {
			return err
		}
	}
}
func createBoundary() string {
	return "$gorilla" + utils.CreateRandomString(12) + "$"
}
