package msdns

import (
	"strings"
	"testing"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
)

// fakeShell records what the provider asked PowerShell to do.
type fakeShell struct {
	calls []string
}

func (f *fakeShell) Exit()                                                    {}
func (f *fakeShell) GetDNSServerZoneAll(string) ([]string, error)             { return nil, nil }
func (f *fakeShell) GetDNSZoneRecords(string, string) ([]nativeRecord, error) { return nil, nil }
func (f *fakeShell) RecordCreate(_, _ string, rec *models.RecordConfig) error {
	f.calls = append(f.calls, "create "+rec.Name+" "+rec.Type+" "+rec.GetRDATA().String())
	return nil
}
func (f *fakeShell) RecordDelete(_, _ string, rec *models.RecordConfig) error {
	f.calls = append(f.calls, "delete "+rec.Name+" "+rec.Type+" "+rec.GetRDATA().String())
	return nil
}
func (f *fakeShell) RecordModify(_, _ string, old, rec *models.RecordConfig) error {
	f.calls = append(f.calls, "modify "+old.Name+" "+old.Type+" "+old.GetRDATA().String()+" -> "+rec.GetRDATA().String())
	return nil
}
func (f *fakeShell) RecordModifyTTL(_, _ string, old *models.RecordConfig, ttl uint32) error {
	f.calls = append(f.calls, "ttl "+old.Name+" "+old.Type+" "+old.GetRDATA().String()+" -> "+itoa(int(ttl)))
	return nil
}

// runCorrections diffs existing vs desired and runs every correction.
func runCorrections(t *testing.T, existing, desired func(dc *models.DomainConfig) models.Records) []string {
	t.Helper()
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	dc.Records = desired(dc)
	found := existing(dc)

	shell := &fakeShell{}
	p := &msdnsProvider{shell: shell}
	corrs, _, err := p.GetZoneRecordsCorrections(dc, found)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corrs {
		if c.F == nil {
			continue
		}
		if err := c.F(); err != nil {
			t.Fatal(err)
		}
	}
	return shell.calls
}

func TestCorrections_TTLOnly(t *testing.T) {
	// One A record whose only change is the TTL: use the cheap in-place update.
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "1.2.3.4")}
		},
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("www", 600, dnsv2.TypeA, "1.2.3.4")}
		})
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "ttl www A 1.2.3.4 -> 600") {
		t.Errorf("calls = %q", calls)
	}
}

// Set-DnsServerResourceRecord's TTL command is applied to every record of
// the label+type. If there are two A records and only one changes TTL,
// the shortcut would also rewrite the other. It must delete+create instead.
func TestCorrections_TTLOnlyWithSiblingRecordDoesNotUseShortcut(t *testing.T) {
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{
				dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "1.2.3.4"),
				dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "5.6.7.8"),
			}
		},
		func(dc *models.DomainConfig) models.Records {
			return models.Records{
				dc.MustNewRecordConfig("www", 600, dnsv2.TypeA, "1.2.3.4"),
				dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "5.6.7.8"),
			}
		})
	for _, c := range calls {
		if strings.HasPrefix(c, "ttl ") {
			t.Fatalf("TTL shortcut used with sibling records: %q", calls)
		}
	}
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "modify www A 1.2.3.4") {
		t.Errorf("calls = %q", calls)
	}
}

// Set-DnsServerResourceRecord can not change NAPTR records (WIN32 13 on
// Windows Server 2022), so a NAPTR TTL change must delete+create via dnscmd.
func TestCorrections_TTLOnlyNAPTRDoesNotUseShortcut(t *testing.T) {
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 100, 10, "U", "E2U+sip", "!^.*$!sip:x@example.com!", ".")}
		},
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("n", 999, dnsv2.TypeNAPTR, 100, 10, "U", "E2U+sip", "!^.*$!sip:x@example.com!", ".")}
		})
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "modify n NAPTR") {
		t.Errorf("calls = %q", calls)
	}
}

// With no apex NS in the configuration, the server's own apex NS records
// (one per DNS server in an AD zone) must be left alone, not deleted.
func TestCorrections_ApexNSKeptWhenNotDeclared(t *testing.T) {
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{
				dc.MustNewRecordConfig("@", 3600, dnsv2.TypeNS, "dc1.example.com."),
				dc.MustNewRecordConfig("@", 3600, dnsv2.TypeNS, "dc2.example.com."),
				dc.MustNewRecordConfig("old", 300, dnsv2.TypeA, "1.1.1.1"),
			}
		},
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("new", 300, dnsv2.TypeA, "2.2.2.2")}
		})
	for _, c := range calls {
		if strings.Contains(c, " NS ") {
			t.Fatalf("apex NS touched: %q", calls)
		}
	}
	if len(calls) != 2 {
		t.Errorf("calls = %q", calls)
	}
}

// Once the configuration declares an apex NS record, the user manages the
// whole apex NS set, so undeclared ones are removed.
func TestCorrections_ApexNSManagedWhenDeclared(t *testing.T) {
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{
				dc.MustNewRecordConfig("@", 3600, dnsv2.TypeNS, "dc1.example.com."),
				dc.MustNewRecordConfig("@", 3600, dnsv2.TypeNS, "dc2.example.com."),
			}
		},
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("@", 3600, dnsv2.TypeNS, "dc1.example.com.")}
		})
	if len(calls) != 1 || !strings.Contains(calls[0], "dc2.example.com.") {
		t.Errorf("calls = %q", calls)
	}
}

// Non-apex NS records (delegations) are ordinary records.
func TestCorrections_DelegationNSStillDeleted(t *testing.T) {
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("sub", 3600, dnsv2.TypeNS, "ns.sub.example.com.")}
		},
		func(dc *models.DomainConfig) models.Records { return models.Records{} })
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "delete sub NS") {
		t.Errorf("calls = %q", calls)
	}
}

func TestCorrections_CreateDelete(t *testing.T) {
	calls := runCorrections(t,
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("old", 300, dnsv2.TypeA, "1.1.1.1")}
		},
		func(dc *models.DomainConfig) models.Records {
			return models.Records{dc.MustNewRecordConfig("new", 300, dnsv2.TypeA, "2.2.2.2")}
		})
	got := strings.Join(calls, "|")
	if !strings.Contains(got, "create new A 2.2.2.2") || !strings.Contains(got, "delete old A 1.1.1.1") || len(calls) != 2 {
		t.Errorf("calls = %q", calls)
	}
}
