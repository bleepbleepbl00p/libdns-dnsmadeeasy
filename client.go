package dnsmadeeasy

import (
	"context"
	"fmt"
	"strings"
	"time"

	dme "github.com/john-k/dnsmadeeasy"
	"github.com/libdns/libdns"
)

func (p *Provider) init(ctx context.Context) {
	p.once.Do(func() {
		p.client = *dme.GetClient(
			p.APIKey,
			p.SecretKey,
			p.APIEndpoint,
		)
	})
}

func recordFromDmeRecord(dmeRecord dme.Record) libdns.Record {
	rr := libdns.RR{
		Name: dmeRecord.Name,
		Type: dmeRecord.Type,
		TTL:  time.Duration(dmeRecord.Ttl) * time.Second,
	}

	switch dmeRecord.Type {
	case "MX":
		// MX Data format: "preference target"
		rr.Data = fmt.Sprintf("%d %s", dmeRecord.MxLevel, dmeRecord.Value)
	case "SRV":
		// SRV Data format: "priority weight port target"
		rr.Data = fmt.Sprintf("%d %d %d %s", dmeRecord.Priority, dmeRecord.Weight, dmeRecord.Port, dmeRecord.Value)
	default:
		rr.Data = dmeRecord.Value
	}

	rec, _ := rr.Parse()
	return rec
}

func dmeRecordFromRecord(record libdns.Record) (dme.Record, error) {
	rr := record.RR()
	var dmeRecord dme.Record

	dmeRecord.Name = rr.Name
	dmeRecord.Type = rr.Type
	dmeRecord.Value = rr.Data
	dmeRecord.Ttl = int(rr.TTL.Seconds())
	// DNSMadeEasy fails to accept zero TTL, so use a default value
	if dmeRecord.Ttl == 0 {
		dmeRecord.Ttl = 120
	}
	// Likewise, DNSMadeEasy doesn't accept a blank GtdLocation
	dmeRecord.GtdLocation = "DEFAULT"

	// Handle MX/SRV — extract structured fields from typed records
	switch rec := record.(type) {
	case libdns.MX:
		dmeRecord.MxLevel = int(rec.Preference)
		dmeRecord.Value = strings.TrimSuffix(rec.Target, ".")
	case libdns.SRV:
		dmeRecord.Priority = int(rec.Priority)
		dmeRecord.Weight = int(rec.Weight)
		dmeRecord.Port = int(rec.Port)
		dmeRecord.Value = strings.TrimSuffix(rec.Target, ".")
		dmeRecord.Name = rec.Name
	}

	return dmeRecord, nil
}
