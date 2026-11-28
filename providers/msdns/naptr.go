package msdns

// NAPTR records are not supported by the PowerShell module.
// Until this bug is fixed we use old-school commands instead.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	dnsrdata "codeberg.org/miekg/dns/rdata"
	"github.com/DNSControl/dnscontrol/v5/models"
)

// dnscmdCheck turns a failing dnscmd (it reports errors on stdout and with
// its exit code) into a PowerShell error, which DNSControl sees on stderr.
// Without it a failed dnscmd was reported as SUCCESS.
const dnscmdCheck = `if ($LASTEXITCODE -ne 0) { Write-Error ('dnscmd failed (exit code ' + $LASTEXITCODE + '): ' + (($out | Where-Object { $_ -match 'fail|invalid|error' }) -join ' ')) } ; `

// naptrArg quotes one NAPTR field for dnscmd. Windows PowerShell does not
// pass an empty string to a native command at all, so dnscmd got too few
// arguments ("Invalid Data!"). With legacy argument passing (the only kind
// in Windows PowerShell 5.1), '""' arrives as an empty argument.
func naptrArg(s string) string {
	if s == "" {
		return `'""'`
	}
	return escapePS(s)
}

func generatePSCreateNaptr(dnsServerName, domain string, rec *models.RecordConfig) string {
	var computername string
	if dnsServerName != "" {
		computername = escapePS(dnsServerName) + " "
	}

	n := rec.AsNAPTR()
	var b bytes.Buffer
	fmt.Fprintf(&b, `$zoneName    = %s ; `, escapePS(domain))
	fmt.Fprintf(&b, `$rrName      = %s ; `, escapePS(rec.Name))
	fmt.Fprintf(&b, `$Order       = %d ; `, n.Order)
	fmt.Fprintf(&b, `$Preference  = %d ; `, n.Preference)
	fmt.Fprintf(&b, `$Flags       = %s ; `, naptrArg(n.Flags))
	fmt.Fprintf(&b, `$Service     = %s ; `, naptrArg(n.Service))
	fmt.Fprintf(&b, `$Regex       = %s ; `, naptrArg(n.Regexp))
	fmt.Fprintf(&b, `$Replacement = %s ; `, naptrArg(n.Replacement))
	fmt.Fprintf(&b, `$PSNativeCommandArgumentPassing = 'Legacy' ; `)
	fmt.Fprintf(&b, `$out = dnscmd %s/recordadd $zoneName $rrName %d naptr $Order $Preference $Flags $Service $Regex $Replacement 2>&1 ; `, computername, rec.TTL)
	b.WriteString(dnscmdCheck)
	return b.String()
}

func generatePSDeleteNaptr(dnsServerName, domain string, rec *models.RecordConfig) string {
	n := rec.AsNAPTR()
	target := n.Replacement
	if target == "" {
		target = "."
	}

	var computername string
	if dnsServerName != "" {
		computername = escapePS(dnsServerName) + " "
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, `$zoneName    = %s ; `, escapePS(domain))
	fmt.Fprintf(&b, `$rrName      = %s ; `, escapePS(rec.Name))
	fmt.Fprintf(&b, `$Order       = %d ; `, n.Order)
	fmt.Fprintf(&b, `$Preference  = %d ; `, n.Preference)
	fmt.Fprintf(&b, `$Flags       = %s ; `, naptrArg(n.Flags))
	fmt.Fprintf(&b, `$Service     = %s ; `, naptrArg(n.Service))
	fmt.Fprintf(&b, `$Regex       = %s ; `, naptrArg(n.Regexp))
	fmt.Fprintf(&b, `$Replacement = %s ; `, naptrArg(target))
	fmt.Fprintf(&b, `$PSNativeCommandArgumentPassing = 'Legacy' ; `)
	fmt.Fprintf(&b, `$out = dnscmd %s/recorddelete $zoneName $rrName naptr $Order $Preference $Flags $Service $Regex $Replacement /f 2>&1 ; `, computername)
	b.WriteString(dnscmdCheck)
	return b.String()
}

// decoding

func decodeRecordDataNaptr(s string) (dnsrdata.NAPTR, error) {
	// These strings look like this:
	// C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F72672E
	// The first 2 groups of 16 bits (4 hex digits) are uint16.
	// The rest are 4 length-prefixed strings.
	// The string should be entirely consumed.
	var n dnsrdata.NAPTR
	var err error

	if s, n.Order, err = eatUint16(s); err != nil {
		return n, fmt.Errorf("NAPTR order: %w", err)
	}
	if s, n.Preference, err = eatUint16(s); err != nil {
		return n, fmt.Errorf("NAPTR preference: %w", err)
	}
	if s, n.Flags, err = eatString(s); err != nil {
		return n, fmt.Errorf("NAPTR flags: %w", err)
	}
	if s, n.Service, err = eatString(s); err != nil {
		return n, fmt.Errorf("NAPTR service: %w", err)
	}
	if s, n.Regexp, err = eatString(s); err != nil {
		return n, fmt.Errorf("NAPTR regexp: %w", err)
	}
	if s, n.Replacement, err = eatString(s); err != nil {
		return n, fmt.Errorf("NAPTR replacement: %w", err)
	}

	// At this point we should have consumed the entire string.
	if s != "" {
		return n, fmt.Errorf("NAPTR data has %d unexpected trailing hex digits: %q", len(s), s)
	}

	return n, nil
}

var errShortNaptr = errors.New("NAPTR data is truncated")

// eatUint16 consumes the first 16 bits of the string, returns the remaining
// bytes of the string, and the value as a uint16. The value is stored
// byte-swapped (little endian).
func eatUint16(s string) (string, uint16, error) {
	if len(s) < 4 {
		return s, 0, errShortNaptr
	}
	value, err := strconv.ParseUint(s[2:4]+s[0:2], 16, 16)
	if err != nil {
		return s, 0, err
	}
	return s[4:], uint16(value), nil
}

// eatString consumes an encoded string (8-bit length byte, then the string).
func eatString(s string) (string, string, error) {
	if len(s) < 2 {
		return s, "", errShortNaptr
	}
	sl, err := strconv.ParseUint(s[:2], 16, 8)
	if err != nil {
		return s, "", err
	}
	last := 2 + int(sl)*2
	if len(s) < last {
		return s, "", errShortNaptr
	}
	ret, err := hex.DecodeString(s[2:last])
	if err != nil {
		return s, "", err
	}

	return s[last:], string(ret), nil
}
