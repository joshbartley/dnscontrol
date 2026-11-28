package msdns

import (
	"encoding/json"
	"errors"
	"runtime"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/providers"
)

// msdnsProvider implements the DNSServiceProvider interface for
// Microsoft DNS Server (the DNS role in Windows Server).
type msdnsProvider struct {
	dnsserver  string      // Which DNS Server to update
	pssession  string      // Remote machine to PSSession to
	psusername string      // Remote username for PSSession
	pspassword string      // Remote password for PSSession
	shell      DNSAccessor // Handle for running PowerShell
}

// Register with the dnscontrol system.
func init() {
	providers.Register[*msdnsProvider]("MSDNS", providers.Definition{
		FriendlyName: "Microsoft DNS Server on Microsoft Windows Server",
		// TODO: A maintainer must be named here. Lack of one is why this
		// provider was removed in 2025. See issue #2878.
		Maintainer: "@joshbartley",
		SupportedTypes: []string{
			"A",
			"AAAA",
			"CNAME",
			"MX",
			"NAPTR",
			"NS",
			"PTR",
			"SRV",
			"TXT",
			"CAA:Unimplemented:Add-DnsServerResourceRecord has no -CAA switch",
			"DNAME:Unimplemented:There is no PowerShell cmdlet to create them",
		},
		// All commands go through one PowerShell process, so they are
		// serialized anyway (as in v4, where this was Unimplemented).
		CanConcur:   providers.Cannot("All commands share one PowerShell session"),
		CanDualHost: providers.Cannot("This driver does not manage NS records, so should not be used for dual-host scenarios"),
		CredFields: []providers.CredsField{
			{Key: "dnsserver", Label: "DNS server", Help: "Name of the DNS server to manage. Blank means the local machine."},
			{Key: "pssession", Label: "PowerShell session host", Help: "Run the PowerShell commands on this remote host via PSSession. Blank means run locally."},
			{Key: "psusername", Label: "PSSession username", Help: "Username to authenticate to the PSSession host (optional)."},
			{Key: "pspassword", Label: "PSSession password", Help: "Password to authenticate to the PSSession host (optional).", Secret: true},
		},
		CreateDomainsReason: "This provider assumes the zone already exists on the DNS server",
	})
}

// Initialize starts PowerShell and records the connection parameters.
func (client *msdnsProvider) Initialize(config map[string]string, _ json.RawMessage, _ *providers.CreateOptions) error {
	if runtime.GOOS != "windows" && config["pssession"] == "" {
		// The DNS Server cmdlets only exist on Windows. Elsewhere the
		// only way to reach them is through a remote PSSession.
		return errors.New("MSDNS: on non-Windows systems the \"pssession\" setting is required (the DnsServer PowerShell module only exists on Windows)")
	}

	shell, err := newPowerShell(config)
	if err != nil {
		return err
	}
	*client = msdnsProvider{
		dnsserver:  config["dnsserver"],
		pssession:  config["pssession"],
		psusername: config["psusername"],
		pspassword: config["pspassword"],
		shell:      shell,
	}
	return nil
}

// GetZoneRecords gathers the DNS records and converts them to
// dnscontrol's format.
func (client *msdnsProvider) GetZoneRecords(dc *models.DomainConfig) (models.Records, error) {
	// Get the existing DNS records in native format.
	nativeExistingRecords, err := client.shell.GetDNSZoneRecords(client.dnsserver, dc.Name)
	if err != nil {
		return nil, err
	}
	// Convert them to DNScontrol's native format:
	existingRecords := make(models.Records, 0, len(nativeExistingRecords))
	for _, rr := range nativeExistingRecords {
		rc, err := nativeToRecords(dc, rr)
		if err != nil {
			return nil, err
		}
		if rc != nil {
			existingRecords = append(existingRecords, rc)
		}
	}

	return existingRecords, nil
}

// NB(tlim): If we want to implement a registrar, refer to
// http://go.microsoft.com/fwlink/?LinkId=288158
// (Get-DnsServerZoneDelegation) for hints about which PowerShell
// commands to use.
