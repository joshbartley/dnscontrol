package msdns

import (
	"testing"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/nrc"
)

// Expectations from tests against Windows Server 2022 (lab/FUZZ-REPORT.md).
func TestAuditRecords(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	txt := func(s string) *models.RecordConfig {
		rc, err := dc.NewRecordConfigParse("t", 300, dnsv2.TypeTXT, s, nrc.Flags{TxtDontParse: true})
		if err != nil {
			t.Fatal(err)
		}
		return rc
	}
	long := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = 'x'
		}
		return string(b)
	}
	tests := []struct {
		name   string
		rc     *models.RecordConfig
		reject bool
	}{
		{"txt double quote", txt(`say "hi"`), false},
		{"txt single quote", txt(`it's`), false},
		{"txt backtick", txt("a`b"), false},
		{"txt semicolon", txt(`a;b`), false},
		{"txt dollar", txt(`$(x)`), false},
		{"txt 254", txt(long(254)), false},
		{"txt 255", txt(long(255)), true},
		{"txt backslash", txt(`a\b`), true},
		{"txt LF", txt("a\nb"), true},
		{"txt CR", txt("a\rb"), true},
		{"txt NUL", txt("a\x00b"), true},
		{"naptr ok", dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 1, 1, "U", "s", "it's $(x)", "."), false},
		{"naptr dquote", dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 1, 1, "U", "s", `a"b`, "."), true},
		{"ttl max", dc.MustNewRecordConfig("a", 2147483647, dnsv2.TypeA, "1.2.3.4"), false},
		{"ttl too large", dc.MustNewRecordConfig("a", 2147483648, dnsv2.TypeA, "1.2.3.4"), true},
	}
	p := &msdnsProvider{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := p.AuditRecords(models.Records{tt.rc})
			if got := len(errs) > 0; got != tt.reject {
				t.Errorf("rejected=%v want %v (errs=%v)", got, tt.reject, errs)
			}
		})
	}
}
