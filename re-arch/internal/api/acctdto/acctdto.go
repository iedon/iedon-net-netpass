// Package acctdto holds the shared radacct presentation DTO used by both the
// self-service usage board and the admin accounting board.
package acctdto

import (
	"time"

	"github.com/iedon/netpass/internal/db/dbgen"
)

// RadacctView is the JSON shape of a radacct row exposed by the API.
type RadacctView struct {
	ID             int64      `json:"id"`
	Username       string     `json:"username"`
	StartTime      *time.Time `json:"startTime"`
	StopTime       *time.Time `json:"stopTime"`
	SessionTime    *int32     `json:"sessionTime"`
	InputOctets    int64      `json:"inputOctets"`
	OutputOctets   int64      `json:"outputOctets"`
	NasIPAddress   string     `json:"nasIpAddress"`
	FramedIP       string     `json:"framedIp"`
	FramedIPv6     string     `json:"framedIpv6"`
	CallingMAC     string     `json:"callingMac"`
	CalledStation  string     `json:"calledStation"`
	ServiceType    string     `json:"serviceType"`
	FramedProto    string     `json:"framedProtocol"`
	TerminateCause string     `json:"terminateCause"`
	Online         bool       `json:"online"`
}

// FromRadacct maps a sqlc radacct row to its API view.
func FromRadacct(r dbgen.Radacct) RadacctView {
	v := RadacctView{
		ID:             r.Radacctid,
		Username:       r.Username,
		InputOctets:    r.Acctinputoctets.Int64,
		OutputOctets:   r.Acctoutputoctets.Int64,
		NasIPAddress:   r.Nasipaddress,
		FramedIP:       r.Framedipaddress,
		FramedIPv6:     r.Framedipv6address,
		CallingMAC:     r.Callingstationid,
		CalledStation:  r.Calledstationid,
		ServiceType:    r.Servicetype.String,
		FramedProto:    r.Framedprotocol.String,
		TerminateCause: r.Acctterminatecause,
		Online:         !r.Acctstoptime.Valid,
	}
	if r.Acctstarttime.Valid {
		v.StartTime = &r.Acctstarttime.Time
	}
	if r.Acctstoptime.Valid {
		v.StopTime = &r.Acctstoptime.Time
	}
	if r.Acctsessiontime.Valid {
		v.SessionTime = &r.Acctsessiontime.Int32
	}
	return v
}
