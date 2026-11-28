// Copyright (c) 2017 Gorillalabs. All rights reserved.

package utils

import (
	"encoding/base64"
	"strings"
)

// QuoteArg returns a PowerShell expression whose value is the string s,
// with no expansion of `$`, backtick or `$(...)`.
//
// Printable ASCII is returned as a single-quoted (literal) string. Anything
// else is sent as base64 and decoded by PowerShell: commands reach
// PowerShell through stdin, which Windows PowerShell decodes with the
// console code page (e.g. 437), so "café" written by DNSControl arrived as
// "caf├⌐". Base64 also keeps line breaks out of the command line.
func QuoteArg(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" +
				base64.StdEncoding.EncodeToString([]byte(s)) + "')))"
		}
	}
	// The typographic quotes U+2018..U+201B, which PowerShell also accepts
	// as single quotes, are not ASCII, so they never get here.
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
