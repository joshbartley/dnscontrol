package msdns

import (
	"fmt"

	"github.com/DNSControl/dnscontrol/v5/models"
	"github.com/DNSControl/dnscontrol/v5/pkg/diff2"
)

// GetZoneRecordsCorrections returns a list of corrections that will turn existing records into dc.Records.
func (client *msdnsProvider) GetZoneRecordsCorrections(dc *models.DomainConfig, foundRecords models.Records) ([]*models.Correction, int, error) {
	var corrections []*models.Correction

	foundRecords = protectApexNS(foundRecords, dc)

	changes, actualChangeCount, err := diff2.ByRecord(foundRecords, dc, nil)
	if err != nil {
		return nil, 0, err
	}

	var corr *models.Correction
	for _, change := range changes {
		msgsJoined := change.MsgsJoined
		switch change.Type {
		case diff2.REPORT:
			corr = &models.Correction{Msg: msgsJoined}
		case diff2.CREATE:
			newrec := change.New[0]
			corr = &models.Correction{
				Msg: msgsJoined,
				F: func() error {
					return client.createOneRecord(client.dnsserver, dc.Name, newrec)
				},
			}
		case diff2.CHANGE:
			oldrec := change.Old[0]
			newrec := change.New[0]
			var f func(dnsserver string, zonename string, oldrec *models.RecordConfig, newrec *models.RecordConfig) error
			if change.HintOnlyTTL && recordSetLen(foundRecords, oldrec) == 1 && oldrec.Type != "NAPTR" {
				// (NAPTR is excluded: Set-DnsServerResourceRecord fails on
				// NAPTR records with "OldInputObject ... has an invalid
				// value" (WIN32 13) on Windows Server 2022.)
				// If we're only changing the TTL, and there is exactly one
				// record of type oldrec.Type at this label, then we can do the
				// TTL change in one command instead of deleting and re-creating
				// the record. (The command changes every record at this
				// label+type, so with more than one it would change the
				// TTL of records that should not change.)
				f = client.modifyRecordTTL
			} else {
				f = client.modifyOneRecord
			}
			corr = &models.Correction{
				Msg: msgsJoined,
				F: func() error {
					return f(client.dnsserver, dc.Name, oldrec, newrec)
				},
			}
		case diff2.DELETE:
			oldrec := change.Old[0]
			corr = &models.Correction{
				Msg: msgsJoined,
				F: func() error {
					return client.deleteOneRecord(client.dnsserver, dc.Name, oldrec)
				},
			}
		default:
			panic(fmt.Sprintf("unhandled change.Type %s", change.Type))
		}

		corrections = append(corrections, corr)
	}

	return corrections, actualChangeCount, nil
}

// protectApexNS hides the zone's existing apex NS records from the diff when
// the configuration declares none, so they are left alone instead of deleted.
//
// Windows DNS (and especially Active Directory integrated zones, where every
// DNS server registers itself) maintains the apex NS records. Deleting them
// because dnsconfig.js is silent about them breaks delegation, zone-transfer
// notification and AD replication lookups. If the configuration declares any
// apex NS record (NAMESERVER() or NS("@", ...)), the user has taken over the
// set and it is managed like any other record.
func protectApexNS(existing models.Records, dc *models.DomainConfig) models.Records {
	for _, rc := range dc.Records {
		if rc.Type == "NS" && rc.Name == "@" {
			return existing
		}
	}
	kept := make(models.Records, 0, len(existing))
	for _, rc := range existing {
		if rc.Type == "NS" && rc.Name == "@" {
			continue
		}
		kept = append(kept, rc)
	}
	return kept
}

// recordSetLen returns how many of the existing records have the same label and
// type as rc.
func recordSetLen(existing models.Records, rc *models.RecordConfig) int {
	n := 0
	for _, e := range existing {
		if e.Name == rc.Name && e.Type == rc.Type {
			n++
		}
	}
	return n
}

func (client *msdnsProvider) deleteOneRecord(dnsserver, zonename string, oldrec *models.RecordConfig) error {
	return client.shell.RecordDelete(dnsserver, zonename, oldrec)
}

func (client *msdnsProvider) createOneRecord(dnsserver, zonename string, newrec *models.RecordConfig) error {
	return client.shell.RecordCreate(dnsserver, zonename, newrec)
}

func (client *msdnsProvider) modifyOneRecord(dnsserver, zonename string, oldrec, newrec *models.RecordConfig) error {
	return client.shell.RecordModify(dnsserver, zonename, oldrec, newrec)
}

func (client *msdnsProvider) modifyRecordTTL(dnsserver, zonename string, oldrec, newrec *models.RecordConfig) error {
	return client.shell.RecordModifyTTL(dnsserver, zonename, oldrec, newrec.TTL)
}
