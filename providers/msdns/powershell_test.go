package msdns

import (
	"strings"
	"testing"

	dnsv2 "codeberg.org/miekg/dns"
	"github.com/DNSControl/dnscontrol/v5/models"
)

func Test_generatePSZoneAll(t *testing.T) {
	type args struct {
		dnsserver string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "local",
			args: args{},
			want: `ConvertTo-Json -InputObject @(Get-DnsServerZone | Select-Object -Property ZoneName)`,
		},
		{
			name: "remote",
			args: args{dnsserver: "mydnsserver"},
			want: `ConvertTo-Json -InputObject @(Get-DnsServerZone -ComputerName 'mydnsserver' | Select-Object -Property ZoneName)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSZoneAll(tt.args.dnsserver); got != strings.TrimSpace(tt.want) {
				t.Errorf("generatePSZoneAll() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

func Test_generatePSZoneDump(t *testing.T) {
	type args struct {
		domainname string
		dnsserver  string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "local",
			args: args{domainname: "example.com"},
			want: `$OutputEncoding = [Text.UTF8Encoding]::UTF8 ; Get-DnsServerResourceRecord -ZoneName 'example.com' | Select-Object -Property * -ExcludeProperty Cim* | ConvertTo-Json -depth 4 | Out-File 'foo' -Encoding utf8`,
		},
		{
			name: "remote",
			args: args{domainname: "example.com", dnsserver: "mydnsserver"},
			want: `$OutputEncoding = [Text.UTF8Encoding]::UTF8 ; Get-DnsServerResourceRecord -ComputerName 'mydnsserver' -ZoneName 'example.com' | Select-Object -Property * -ExcludeProperty Cim* | ConvertTo-Json -depth 4 | Out-File 'foo' -Encoding utf8`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSZoneDump(tt.args.dnsserver, tt.args.domainname, "foo", false); got != strings.TrimSpace(tt.want) {
				t.Errorf("generatePSZoneDump() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

func Test_generatePSModify(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	recA1 := dc.MustNewRecordConfig("@", 300, dnsv2.TypeA, "1.2.3.4")
	recA2 := dc.MustNewRecordConfig("@", 300, dnsv2.TypeA, "10.20.30.40")
	recMX1 := dc.MustNewRecordConfig("@", 300, dnsv2.TypeMX, 5, "foo.com.")
	recMX2 := dc.MustNewRecordConfig("@", 300, dnsv2.TypeMX, 50, "foo2.com.")

	type args struct {
		domain    string
		dnsserver string
		old       *models.RecordConfig
		rec       *models.RecordConfig
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "A", args: args{domain: "example.com", dnsserver: "", old: recA1, rec: recA2},
			want: `echo DELETE 'A' '@' '1.2.3.4' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name '@' -RRType 'A' -RecordData '1.2.3.4' ; echo CREATE 'A' '@' '10.20.30.40' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name '@' -TimeToLive $(New-TimeSpan -Seconds 300) -A -IPv4Address '10.20.30.40'`,
		},
		{
			name: "MX1", args: args{domain: "example.com", dnsserver: "", old: recMX1, rec: recMX2},
			want: `echo DELETE 'MX' '@' '5 foo.com.' ; Remove-DnsServerResourceRecord -Force -ZoneName 'example.com' -Name '@' -RRType 'MX' -RecordData 5,'foo.com.' ; echo CREATE 'MX' '@' '50 foo2.com.' ; Add-DnsServerResourceRecord -ZoneName 'example.com' -Name '@' -TimeToLive $(New-TimeSpan -Seconds 300) -MX -MailExchange 'foo2.com.' -Preference 50`,
		},
		{
			name: "A-remote", args: args{domain: "example.com", dnsserver: "myremote", old: recA1, rec: recA2},
			want: `echo DELETE 'A' '@' '1.2.3.4' ; Remove-DnsServerResourceRecord -ComputerName 'myremote' -Force -ZoneName 'example.com' -Name '@' -RRType 'A' -RecordData '1.2.3.4' ; echo CREATE 'A' '@' '10.20.30.40' ; Add-DnsServerResourceRecord -ComputerName 'myremote' -ZoneName 'example.com' -Name '@' -TimeToLive $(New-TimeSpan -Seconds 300) -A -IPv4Address '10.20.30.40'`,
		},
		{
			name: "MX1-remote", args: args{domain: "example.com", dnsserver: "yourremote", old: recMX1, rec: recMX2},
			want: `echo DELETE 'MX' '@' '5 foo.com.' ; Remove-DnsServerResourceRecord -ComputerName 'yourremote' -Force -ZoneName 'example.com' -Name '@' -RRType 'MX' -RecordData 5,'foo.com.' ; echo CREATE 'MX' '@' '50 foo2.com.' ; Add-DnsServerResourceRecord -ComputerName 'yourremote' -ZoneName 'example.com' -Name '@' -TimeToLive $(New-TimeSpan -Seconds 300) -MX -MailExchange 'foo2.com.' -Preference 50`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := generatePSModify(tt.args.dnsserver, tt.args.domain, tt.args.old, tt.args.rec); strings.TrimSpace(got) != strings.TrimSpace(tt.want) {
				t.Errorf("generatePSModify() = got=(\n%s\n) want=(\n%s\n)", got, tt.want)
			}
		})
	}
}

// Every command must be a single line: the PSSession wrapper hangs otherwise.
func Test_commandsAreSingleLine(t *testing.T) {
	dc, err := models.NewDomainConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	a1 := dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "1.2.3.4")
	a2 := dc.MustNewRecordConfig("www", 300, dnsv2.TypeA, "5.6.7.8")
	cmds := map[string]string{
		"zoneall":   generatePSZoneAll("srv"),
		"zonedump":  generatePSZoneDump("srv", "example.com", "f", false),
		"zonedump2": generatePSZoneDump("srv", "example.com", "", true),
		"create":    generatePSCreate("srv", "example.com", a1),
		"delete":    generatePSDelete("srv", "example.com", a1),
		"modify":    generatePSModify("srv", "example.com", a1, a2),
		"modifyttl": generatePSModifyTTL("srv", "example.com", a1, 99),
	}
	for name, c := range cmds {
		if strings.ContainsAny(c, "\r\n") {
			t.Errorf("%s: command contains a line break: %q", name, c)
		}
	}
}

// Over a PSSession the zone dump must come back on stdout, as ASCII only:
// a file would be written on the remote machine, and stdout goes through the
// console code page.
func Test_generatePSZoneDump_stdout(t *testing.T) {
	got := generatePSZoneDump("", "example.com", "", true)
	if strings.Contains(got, "Out-File") {
		t.Errorf("stdout mode must not write a file: %s", got)
	}
	if !strings.Contains(got, `[^\x00-\x7F]`) {
		t.Errorf("stdout mode must escape non-ASCII: %s", got)
	}
}
