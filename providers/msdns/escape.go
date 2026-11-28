package msdns

import "strings"

// psQuoteReplacer doubles every character that PowerShell treats as a
// single quote. PowerShell accepts the typographic quotes U+2018..U+201B as
// well as the ASCII apostrophe as single-quote delimiters, so all of them
// must be doubled or a value could end the string early.
var psQuoteReplacer = strings.NewReplacer(
	"'", "''",
	"‘", "‘‘",
	"’", "’’",
	"‚", "‚‚",
	"‛", "‛‛",
)

// psQuote returns s as a PowerShell single-quoted string literal. Inside a
// single-quoted string PowerShell does no expansion of `$`, backtick or
// `$(...)`, so the value is passed through literally.
func psQuote(s string) string {
	return "'" + psQuoteReplacer.Replace(s) + "'"
}

// escapePS is kept for the NAPTR (dnscmd) code path.
func escapePS(s string) string {
	return psQuote(s)
}
