package dnsmadeeasy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	dme "github.com/john-k/dnsmadeeasy"
	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with DNSMadeEasy
type Provider struct {
	APIKey      string      `json:"api_key,omitempty"`
	SecretKey   string      `json:"secret_key,omitempty"`
	APIEndpoint dme.BaseURL `json:"api_endpoint,omitempty"`
	client      dme.Client
	once        sync.Once
	mutex       sync.Mutex
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.init(ctx)

	var records []libdns.Record

	// first, get the ID for our zone name -- dnsmadeeasy doesn't use the trailing dot
	zoneId, err := p.client.IdForDomain(strings.TrimRight(zone, "."))
	if err != nil {
		return nil, err
	}

	// get an array of DNSMadeEasy Records for our zone
	dmeRecords, err := p.client.EnumerateRecords(zoneId)
	if err != nil {
		return nil, err
	}

	// translate each DNSMadeEasy Domain Record to a libdns Record
	for _, rec := range dmeRecords {
		records = append(records, recordFromDmeRecord(rec))
	}

	return records, nil
}

func createRecords(client dme.Client, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var dmeRecords []dme.Record
	// first, get the ID for our zone name -- dnsmadeeasy doesn't use the trailing dot
	zoneId, err := client.IdForDomain(strings.TrimRight(zone, "."))
	if err != nil {
		return nil, err
	}

	for _, record := range records {
		dmeRecord, err := dmeRecordFromRecord(record)
		if err != nil {
			return []libdns.Record{}, err
		}
		dmeRecords = append(dmeRecords, dmeRecord)
	}

	newDmeRecords, err := client.CreateRecords(zoneId, dmeRecords)
	if err != nil {
		return nil, err
	}

	var newRecords []libdns.Record
	for _, dmeRec := range newDmeRecords {
		// The client.CreateRecords call wraps the value in spurious quotes
		dmeRec.Value = strings.Trim(dmeRec.Value, "\"")
		newRec := recordFromDmeRecord(dmeRec)
		newRecords = append(newRecords, newRec)
	}

	return newRecords, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.init(ctx)

	return createRecords(p.client, zone, records)
}

// SetRecords sets the records in the zone, either by updating existing records or creating new ones.
// It returns the updated records.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.init(ctx)

	zoneId, err := p.client.IdForDomain(strings.TrimRight(zone, "."))
	if err != nil {
		return nil, err
	}

	dmeRecords, err := p.client.EnumerateRecords(zoneId)
	if err != nil {
		return nil, err
	}

	var dmeRecordsToUpdate []dme.Record
	var newRecords []libdns.Record

	for _, record := range records {
		rr := record.RR()
		foundIdx := slices.IndexFunc(dmeRecords, func(dmeRecord dme.Record) bool {
			return rr.Type == dmeRecord.Type && rr.Name == dmeRecord.Name
		})
		if foundIdx == -1 {
			newRecords = append(newRecords, record)
		} else {
			dmeRec, err := dmeRecordFromRecord(record)
			if err != nil {
				fmt.Printf("Could not convert %s record for %s: %s", rr.Type, rr.Name, err)
				continue
			}
			dmeRec.ID = dmeRecords[foundIdx].ID
			dmeRecordsToUpdate = append(dmeRecordsToUpdate, dmeRec)
		}
	}

	updatedDmeRecords, err := p.client.UpdateRecords(zoneId, dmeRecordsToUpdate)
	if err != nil {
		return nil, err
	}

	var updatedRecords []libdns.Record
	for _, record := range updatedDmeRecords {
		updatedRecords = append(updatedRecords, recordFromDmeRecord(record))
	}

	createdRecords, err := createRecords(p.client, zone, newRecords)
	if err != nil {
		return nil, err
	}

	return append(updatedRecords, createdRecords...), nil
}

// DeleteRecords deletes the records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.init(ctx)

	zoneId, err := p.client.IdForDomain(strings.TrimRight(zone, "."))
	if err != nil {
		return nil, err
	}

	allDmeRecords, err := p.client.EnumerateRecords(zoneId)
	if err != nil {
		return nil, err
	}

	var idsToDelete []int
	var deletedRecords []libdns.Record

	for _, record := range records {
		rr := record.RR()
		for _, dmeRec := range allDmeRecords {
			dmeRR := recordFromDmeRecord(dmeRec).RR()
			if rr.Type == dmeRR.Type && rr.Name == dmeRR.Name {
				if rr.Data != "" && rr.Data != dmeRR.Data {
					continue
				}
				idsToDelete = append(idsToDelete, dmeRec.ID)
				deletedRecords = append(deletedRecords, recordFromDmeRecord(dmeRec))
			}
		}
	}

	if len(idsToDelete) > 0 {
		_, err = p.client.DeleteRecords(zoneId, idsToDelete)
		if err != nil {
			return nil, err
		}
	}

	return deletedRecords, nil
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
