// Copyright (c) 2017 Gorillalabs. All rights reserved.

package utils

import "strings"

// quoteReplacer doubles every character that PowerShell treats as a single
// quote: the ASCII apostrophe and the typographic quotes U+2018..U+201B.
var quoteReplacer = strings.NewReplacer(
	"'", "''",
	"‘", "‘‘",
	"’", "’’",
	"‚", "‚‚",
	"‛", "‛‛",
)

// QuoteArg returns s as a PowerShell single-quoted (literal) string. No
// expansion of `$`, backtick or `$(...)` happens inside such a string.
func QuoteArg(s string) string {
	return "'" + quoteReplacer.Replace(s) + "'"
}
