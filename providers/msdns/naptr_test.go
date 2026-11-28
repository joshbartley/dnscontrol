package msdns

import (
	"strings"
	"testing"

	dnsv2 "codeberg.org/miekg/dns"
	dnsrdata "codeberg.org/miekg/dns/rdata"
	"github.com/DNSControl/dnscontrol/v5/models"
)

// Windows PowerShell drops empty-string arguments to native commands, so
// dnscmd got too few arguments, failed with "Invalid Data!", and the
// failure (exit code 87, message on stdout) was reported as SUCCESS.
func Test_generatePSNaptr_emptyFieldsAndErrors(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	rec := dc.MustNewRecordConfig("n", 300, dnsv2.TypeNAPTR, 10, 20, "S", "SIP+D2U", "", "_sip._udp.example.com.")
	for name, c := range map[string]string{
		"create": generatePSCreateNaptr("", "example.com", rec),
		"delete": generatePSDeleteNaptr("", "example.com", rec),
	} {
		if !strings.Contains(c, `$Regex       = '""' ;`) {
			t.Errorf("%s: empty regexp not passed as '\"\"': %s", name, c)
		}
		if !strings.Contains(c, `$LASTEXITCODE -ne 0`) {
			t.Errorf("%s: dnscmd exit code not checked: %s", name, c)
		}
	}
}

func Test_decodeRecordDataNaptr(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    dnsrdata.NAPTR
		wantErr bool
	}{
		{
			name: "ok",
			in:   "C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F72672E",
			want: dnsrdata.NAPTR{Order: 45000, Preference: 46000, Flags: "S", Service: "SIP+D2T", Regexp: "test", Replacement: "_sip._tcp.example.org."},
		},
		// Malformed data used to panic (index out of range) or call log.Fatal(),
		// killing all of dnscontrol. It must be an error.
		{name: "empty", in: "", wantErr: true},
		{name: "short-order", in: "C8A", wantErr: true},
		{name: "short-pref", in: "C8AFB0", wantErr: true},
		{name: "length-exceeds-data", in: "C8AFB0B3FF53", wantErr: true},
		{name: "bad-hex-length", in: "C8AFB0B3ZZ", wantErr: true},
		{name: "bad-hex-body", in: "C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F7267", wantErr: true},
		{
			name:    "trailing-garbage",
			in:      "C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F72672E00",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeRecordDataNaptr(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("decodeRecordDataNaptr() err = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("decodeRecordDataNaptr() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
