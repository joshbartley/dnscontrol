package msdns

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/nrc"
)

var b64ExprRE = regexp.MustCompile(`\(\[Text\.Encoding\]::UTF8\.GetString\(\[Convert\]::FromBase64String\('([A-Za-z0-9+/=]*)'\)\)\)`)

// isPSSingleQuote reports whether r is one of the characters PowerShell
// accepts as a single-quote delimiter.
func isPSSingleQuote(r rune) bool {
	return r == '\'' || (r >= '\u2018' && r <= '\u201B')
}

// splitPSSingleQuoted parses cmd the way PowerShell tokenizes single-quoted
// strings and returns the text outside of them (each literal replaced by
// "<S>") plus the decoded literals.
func splitPSSingleQuoted(t *testing.T, cmd string) (string, []string) {
	t.Helper()
	var code strings.Builder
	var lits []string
	// The base64 form of psQuote is a literal too (its alphabet has no
	// quotes); decode it into a single-quoted literal first.
	cmd = b64ExprRE.ReplaceAllStringFunc(cmd, func(m string) string {
		raw, err := base64.StdEncoding.DecodeString(b64ExprRE.FindStringSubmatch(m)[1])
		if err != nil {
			t.Fatalf("bad base64 in %q", m)
		}
		var q strings.Builder
		for _, r := range string(raw) {
			q.WriteRune(r)
			if isPSSingleQuote(r) {
				q.WriteRune(r)
			}
		}
		return "'" + q.String() + "'"
	})
	rs := []rune(cmd)
	for i := 0; i < len(rs); i++ {
		if !isPSSingleQuote(rs[i]) {
			code.WriteRune(rs[i])
			continue
		}
		var lit strings.Builder
		i++
		for ; ; i++ {
			if i >= len(rs) {
				t.Fatalf("unterminated single-quoted string in %q", cmd)
			}
			if isPSSingleQuote(rs[i]) {
				if i+1 < len(rs) && isPSSingleQuote(rs[i+1]) {
					lit.WriteRune(rs[i])
					i++
					continue
				}
				break
			}
			lit.WriteRune(rs[i])
		}
		lits = append(lits, lit.String())
		code.WriteString("<S>")
	}
	return code.String(), lits
}

// An unbalanced { or ( leaves PowerShell waiting for the rest of the
// statement, so the command never finishes and DNSControl hangs. The
// TTL-only change used to omit the closing } of its ForEach-Object block.
func Test_generatedCommandsBalanced(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	a := dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "1.2.3.4")
	mx := dc.MustNewRecordConfig("@", 300, dnsv2.TypeMX, 10, "mx.example.com.")
	cmds := map[string]string{
		"zoneall":   generatePSZoneAll("srv"),
		"zonedump":  generatePSZoneDump("srv", "example.com", "f", false),
		"zonedump2": generatePSZoneDump("srv", "example.com", "", true),
		"create":    generatePSCreate("srv", "example.com", a),
		"delete":    generatePSDelete("srv", "example.com", mx),
		"modify":    generatePSModify("srv", "example.com", a, a),
		"modifyttl": generatePSModifyTTL("srv", "example.com", a, 99),
	}
	for name, c := range cmds {
		code, _ := splitPSSingleQuoted(t, c)
		for _, p := range []string{"{}", "()"} {
			if o, cl := strings.Count(code, p[:1]), strings.Count(code, p[1:]); o != cl {
				t.Errorf("%s: %d %q but %d %q in %s", name, o, p[:1], cl, p[1:], c)
			}
		}
	}
}

// Get-DnsServerResourceRecord -Name www also returns x.www. The TTL-only
// change then tried to Set the child records too and failed with "Resource
// record in OldInputObject not found" (Windows Server 2022).
func Test_generatePSModifyTTL_onlyThisName(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	for label, want := range map[string]string{"www": `'www'`, "@": `'@'`, "*": `'*'`} {
		c := generatePSModifyTTL("", "example.com", dc.MustNewRecordConfig(label, 300, dnsv2.TypeA, "1.2.3.4"), 99)
		filter := ` | Where-Object { $_.HostName -eq ` + want + ` } | ForEach-Object {`
		if !strings.Contains(c, filter) {
			t.Errorf("label %q: missing %q in %s", label, filter, c)
		}
	}
}

func Test_psQuote_roundTrip(t *testing.T) {
	for _, s := range []string{
		``, `plain`, `it's`, `''`, `"; New-Item C:\inject-proof.txt; "`, `$(New-Item C:\x)`,
		"back`tick", `$env:USERNAME`, "smart\u2018quote\u2019 \u201Aand\u201B", `@'`, `'@`,
	} {
		code, lits := splitPSSingleQuoted(t, psQuote(s))
		if code != "<S>" || len(lits) != 1 || lits[0] != s {
			t.Errorf("psQuote(%q) = %q does not round-trip: code=%q lits=%q", s, psQuote(s), code, lits)
		}
	}
}

// Hostile record data must only ever appear inside single-quoted (literal)
// PowerShell strings. Before this test, values were quoted with Go's %q,
// which produces a PowerShell double-quoted (expanding) string, so a TXT
// record like "$(New-Item C:/x)" ran New-Item on the DNS server.
func Test_generatedCommandsQuoteData(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(txt string) *models.RecordConfig {
		rc, err := dc.NewRecordConfigParse("www", 300, dnsv2.TypeTXT, txt, nrc.Flags{TxtDontParse: true})
		if err != nil {
			t.Fatal(err)
		}
		return rc
	}
	benign := mk("benign")
	for _, hostile := range []string{
		`x$(New-Item -Path C:/inject-proof.txt)y`,
		`"; New-Item -Path C:/inject-proof.txt; "`,
		`'; New-Item -Path C:/inject-proof.txt; '`,
		"\u2019; New-Item -Path C:/inject-proof.txt; \u2019",
		"`\"; New-Item -Path C:/inject-proof.txt; `\"",
		`$env:COMPUTERNAME`,
	} {
		h := mk(hostile)
		pairs := map[string][2]string{
			"create":    {generatePSCreate("srv", "example.com", benign), generatePSCreate("srv", "example.com", h)},
			"delete":    {generatePSDelete("srv", "example.com", benign), generatePSDelete("srv", "example.com", h)},
			"modify":    {generatePSModify("srv", "example.com", benign, benign), generatePSModify("srv", "example.com", h, h)},
			"modifyttl": {generatePSModifyTTL("srv", "example.com", benign, 99), generatePSModifyTTL("srv", "example.com", h, 99)},
		}
		for name, p := range pairs {
			wantCode, _ := splitPSSingleQuoted(t, p[0])
			gotCode, _ := splitPSSingleQuoted(t, p[1])
			if gotCode != wantCode {
				t.Errorf("%s with TXT %q: data leaked out of a literal string:\n got: %s\nwant: %s", name, hostile, gotCode, wantCode)
			}
		}
	}
}
