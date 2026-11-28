// Copyright (c) 2017 Gorillalabs. All rights reserved.

package backend

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

type Local struct{}

func (b *Local) StartProcess(cmd string, args ...string) (Waiter, io.Writer, io.Reader, io.Reader, error) {
	command := exec.Command(cmd, args...)
	if strings.EqualFold(filepath.Base(cmd), "powershell.exe") {
		command.Env = windowsPowerShellEnv(os.Environ())
	}

	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Could not get hold of the PowerShell's stdin stream"+": %w", err)
	}

	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Could not get hold of the PowerShell's stdout stream"+": %w", err)
	}

	stderr, err := command.StderrPipe()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Could not get hold of the PowerShell's stderr stream"+": %w", err)
	}

	err = command.Start()
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Could not spawn PowerShell process"+": %w", err)
	}

	return command, stdin, stdout, stderr, nil
}

// windowsPowerShellEnv returns env with the PowerShell 7 (pwsh) module
// directories removed from PSModulePath.
//
// When DNSControl is started from a PowerShell 7 prompt, PSModulePath lists
// pwsh's own module directories first. Windows PowerShell 5.1 then loads
// pwsh's (incompatible) copies of core modules such as
// Microsoft.PowerShell.Security, and fails with "the module could not be
// loaded" (e.g. for ConvertTo-SecureString). pwsh itself makes the same
// adjustment when it starts powershell.exe.
func windowsPowerShellEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !strings.EqualFold(k, "PSModulePath") {
			out = append(out, kv)
			continue
		}
		var keep []string
		for _, p := range strings.Split(v, ";") {
			if p != "" && !isPwshPath(p) {
				keep = append(keep, p)
			}
		}
		out = append(out, k+"="+strings.Join(keep, ";"))
	}
	return out
}

// pwshModulePathRE matches the module directories PowerShell 7 adds:
// <Documents>\PowerShell\Modules, <Program Files>\PowerShell\Modules and
// <Program Files>\PowerShell\7\Modules. Other "...\PowerShell\Modules"
// directories (e.g. SQL Server's Tools\PowerShell\Modules) are Windows
// PowerShell modules and are kept.
var pwshModulePathRE = regexp.MustCompile(`(?i)[\\/](Documents|Program Files|Program Files \(x86\))[\\/]PowerShell[\\/]([0-9][^\\/]*[\\/])?Modules[\\/]*$`)

func isPwshPath(p string) bool {
	return pwshModulePathRE.MatchString(p)
}
