package msdns

import (
	"errors"
	"fmt"
	"strings"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/rejectif"
)

// AuditRecords returns a list of errors corresponding to the records
// that aren't supported by this provider.  If all records are
// supported, an empty list is returned.
//
// Verified against Windows Server 2022 (see lab/FUZZ-REPORT.md).
// Double quotes, single quotes, backticks and semicolons in TXT used to be
// rejected because the PowerShell quoting was broken; they work now
// (Last verified 2026-11-28).
func (*msdnsProvider) AuditRecords(records models.Records) []error {
	a := rejectif.Auditor{}

	a.Add("MX", rejectif.MxNull) // Last verified 2023-02-02

	a.Add("SRV", rejectif.SrvHasNullTarget) // Last verified 20-0212-28

	a.Add("TXT", rejectif.TxtHasBackslash) // Last verified 2026-11-28: the server drops the backslash ("a\b" is stored as "ab")

	a.Add("TXT", rejectif.TxtIsEmpty) // Last verified 2026-11-28: Add-DnsServerResourceRecord rejects an empty -DescriptiveText

	a.Add("TXT", rejectif.TxtLongerThan(254)) // Last verified 2026-11-28: 254 works, 255 fails with "invalid value"

	a.Add("TXT", txtHasControlLineBreakOrNUL) // Last verified 2026-11-28

	a.Add("NAPTR", naptrHasDoubleQuote) // Last verified 2026-11-28: dnscmd gets mangled arguments ("Invalid Data!")

	a.Add("*", ttlTooLarge) // Last verified 2026-11-28

	return a.Audit(records)
}

// txtHasControlLineBreakOrNUL rejects TXT data containing CR, LF or NUL.
// The server truncates the string at a NUL ("a\000b" is stored as "a", so
// every preview shows a change), and a command containing a line break can
// not be sent through a PSSession.
func txtHasControlLineBreakOrNUL(rc *models.RecordConfig) error {
	if strings.ContainsAny(rc.GetTargetTXTJoined(), "\r\n\x00") {
		return errors.New("TXT record contains a line break or NUL character")
	}
	return nil
}

// naptrHasDoubleQuote rejects NAPTR records with a " in a string field.
// NAPTR records are created with dnscmd, and Windows PowerShell can not
// pass a " inside a native command argument intact.
func naptrHasDoubleQuote(rc *models.RecordConfig) error {
	n := rc.AsNAPTR()
	if strings.Contains(n.Flags+n.Service+n.Regexp+n.Replacement, `"`) {
		return errors.New(`NAPTR record contains a double quote (")`)
	}
	return nil
}

// maxTTL is the largest TTL the DnsServer cmdlets accept: New-TimeSpan
// -Seconds takes an Int32 (and RFC 2181 limits TTLs to 2^31-1).
const maxTTL = 2147483647

func ttlTooLarge(rc *models.RecordConfig) error {
	if rc.TTL > maxTTL {
		return fmt.Errorf("TTL %d is larger than %d", rc.TTL, maxTTL)
	}
	return nil
}
