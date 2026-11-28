// Copyright (c) 2017 Gorillalabs. All rights reserved.

package middleware

import (
	"fmt"
	"strings"

	"github.com/DNSControl/dnscontrol/v5/pkg/powershell/utils"
)

type session struct {
	upstream Middleware
	name     string
}

func NewSession(upstream Middleware, config *SessionConfig) (Middleware, error) {
	asserted, ok := config.Credential.(credential)
	if ok {
		credentialParamValue, err := asserted.prepare(upstream)
		if err != nil {
			return nil, fmt.Errorf("Could not setup credentials"+": %w", err)
		}

		config.Credential = credentialParamValue
	}

	name := "goSess" + utils.CreateRandomString(8)
	args := strings.Join(config.ToArgs(), " ")

	_, _, err := upstream.Execute(fmt.Sprintf("$%s = New-PSSession %s", name, args))
	if err != nil {
		return nil, fmt.Errorf("Could not create new PSSession"+": %w", err)
	}

	return &session{upstream, name}, nil
}

func (s *session) Execute(cmd string) (string, string, error) {
	// The command is sent to PowerShell's stdin inside "Invoke-Command -Script {...}".
	// A line break inside that unfinished block puts PowerShell into
	// continuation-prompt mode and it never runs the command, so the caller
	// would hang forever waiting for output. Surrounding whitespace is
	// harmless to remove; line breaks inside the command are not
	// supported, so fail instead of hanging.
	cmd = strings.TrimSpace(cmd)
	if strings.ContainsAny(cmd, "\r\n") {
		return "", "", fmt.Errorf("PSSession commands must be a single line: %q", cmd)
	}
	return s.upstream.Execute(fmt.Sprintf("Invoke-Command -Session $%s -Script {%s}", s.name, cmd))
}

func (s *session) Exit() {
	// Remove (not Disconnect) the session: a disconnected session stays on
	// the server, holding a wsmprovhost process, until its idle timeout.
	_, _, _ = s.upstream.Execute("Remove-PSSession -Session $" + s.name)
	s.upstream.Exit()
}
