package msdns

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DNSControl/dnscontrol/v5/models"
)

// nativeJSON builds the JSON that Get-DnsServerResourceRecord | ConvertTo-Json
// emits for one record.
func nativeJSON(rtype, host string, ttl int, props string) string {
	return `{"RecordType":"` + rtype + `","HostName":"` + host + `","TimeToLive":{"TotalSeconds":` +
		itoa(ttl) + `},"RecordData":{"CimInstanceProperties":[` + props + `]}}`
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func Test_nativeToRecords(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		json    string
		want    string // rc.String-ish: "label type ttl rdata". "" means (nil, nil)
		wantErr string
	}{
		{
			name: "A",
			json: nativeJSON("A", "www", 300, `{"Name":"IPv4Address","Value":"1.2.3.4"}`),
			want: "www A 300 1.2.3.4",
		},
		{
			name: "A apex",
			json: nativeJSON("A", "@", 60, `{"Name":"IPv4Address","Value":"10.0.0.1"}`),
			want: "@ A 60 10.0.0.1",
		},
		{
			name: "AAAA",
			json: nativeJSON("AAAA", "www", 300, `{"Name":"IPv6Address","Value":"2001:db8::1"}`),
			want: "www AAAA 300 2001:db8::1",
		},
		{
			name: "CNAME",
			json: nativeJSON("CNAME", "alias", 300, `{"Name":"HostNameAlias","Value":"target.example.com."}`),
			want: "alias CNAME 300 target.example.com.",
		},
		{
			name: "MX",
			json: nativeJSON("MX", "@", 300, `{"Name":"MailExchange","Value":"mx.example.com."},{"Name":"Preference","Value":10}`),
			want: "@ MX 300 10 mx.example.com.",
		},
		{
			name: "NS",
			json: nativeJSON("NS", "sub", 300, `{"Name":"NameServer","Value":"ns1.example.com."}`),
			want: "sub NS 300 ns1.example.com.",
		},
		{
			name: "PTR",
			json: nativeJSON("PTR", "4", 300, `{"Name":"PtrDomainName","Value":"host.example.com."}`),
			want: "4 PTR 300 host.example.com.",
		},
		{
			name: "SRV",
			json: nativeJSON("SRV", "_sip._tcp", 300, `{"Name":"DomainName","Value":"sip.example.com."},{"Name":"Port","Value":5060},{"Name":"Priority","Value":1},{"Name":"Weight","Value":2}`),
			want: "_sip._tcp SRV 300 1 2 5060 sip.example.com.",
		},
		{
			name: "TXT",
			json: nativeJSON("TXT", "@", 300, `{"Name":"DescriptiveText","Value":"v=spf1 -all"}`),
			want: `@ TXT 300 "v=spf1 -all"`,
		},
		{
			name: "NAPTR",
			json: nativeJSON("NAPTR", "_sip._tcp", 300, `{"Name":"Data","Value":"C8AFB0B30153075349502B4432540474657374165F7369702E5F7463702E6578616D706C652E6F72672E"}`),
			want: `_sip._tcp NAPTR 300 45000 46000 "S" "SIP+D2T" "test" _sip._tcp.example.org.`,
		},
		{
			name: "SOA is skipped",
			json: nativeJSON("SOA", "@", 3600, `{"Name":"SerialNumber","Value":1}`),
			want: "",
		},
		// Issue #2840: "msdns crashes on DNAME records". Any record type that
		// can't be managed must not abort the whole zone read.
		{
			name: "DNAME is skipped, not fatal",
			json: nativeJSON("DNAME", "old", 300, `{"Name":"DomainNameAlias","Value":"new.example.com."}`),
			want: "",
		},
		{
			name: "CAA is skipped, not fatal",
			json: nativeJSON("CAA", "@", 300, `{"Name":"Data","Value":"000569737375656C657473656E63727970742E6F7267"}`),
			want: "",
		},
		{
			name:    "bad A address",
			json:    nativeJSON("A", "www", 300, `{"Name":"IPv4Address","Value":"not-an-ip"}`),
			wantErr: "invalid IP in A record",
		},
		{
			name:    "A with IPv6 address",
			json:    nativeJSON("A", "www", 300, `{"Name":"IPv4Address","Value":"2001:db8::1"}`),
			wantErr: "invalid IP in A record",
		},
		{
			// Used to return (nil, nil) because the wrong error variable was checked.
			name:    "NAPTR with corrupt data is an error",
			json:    nativeJSON("NAPTR", "x", 300, `{"Name":"Data","Value":"C8AF"}`),
			wantErr: "NAPTR",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nr nativeRecord
			if err := json.Unmarshal([]byte(tt.json), &nr); err != nil {
				t.Fatalf("bad test JSON: %v", err)
			}
			rc, err := nativeToRecords(dc, nr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.want == "" {
				if rc != nil {
					t.Fatalf("got %v, want nil record", rc)
				}
				return
			}
			if rc == nil {
				t.Fatalf("got nil record, want %q", tt.want)
			}
			got := rc.Name + " " + rc.Type + " " + itoa(int(rc.TTL)) + " " + rc.GetRDATA().String()
			if got != tt.want {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func Test_extractProps(t *testing.T) {
	var nr nativeRecord
	js := nativeJSON("SOA", "@", 1, `{"Name":"PrimaryServer","Value":"ns1."},{"Name":"SerialNumber","Value":5},{"Name":"RefreshInterval","Value":{"TotalSeconds":900}},{"Name":"Empty"}`)
	if err := json.Unmarshal([]byte(js), &nr); err != nil {
		t.Fatal(err)
	}
	s, u, err := extractProps(nr.RecordData.CimInstanceProperties)
	if err != nil {
		t.Fatal(err)
	}
	if s["PrimaryServer"] != "ns1." || u["SerialNumber"] != 5 || u["RefreshInterval"] != 900 {
		t.Errorf("unexpected props: %v %v", s, u)
	}
}
