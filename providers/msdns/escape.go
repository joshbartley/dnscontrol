package msdns

import "github.com/DNSControl/dnscontrol/v5/pkg/powershell/utils"

// psQuote returns s as a PowerShell single-quoted string literal. Inside a
// single-quoted string PowerShell does no expansion of `$`, backtick or
// `$(...)`, so the value is passed through literally. Every character
// PowerShell accepts as a single quote (including U+2018..U+201B) is doubled.
func psQuote(s string) string {
	return utils.QuoteArg(s)
}

// escapePS is kept for the NAPTR (dnscmd) code path.
func escapePS(s string) string {
	return psQuote(s)
}
