// Package safediag renders errors for logs and traces using only explicitly
// safe, typed fields (Phase 3E B2). It never includes error message text:
// truncation is not redaction, and SDK messages can embed URLs or response
// fragments.
package safediag

import (
	"context"
	"errors"
	"fmt"
	"strings"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

// Info holds the safe fields of an error chain.
type Info struct {
	Type         string `json:"type"`                     // Go type of the outermost error
	Code         string `json:"code,omitempty"`           // dnsid.VerificationCode
	Transient    *bool  `json:"transient,omitempty"`      // as reported by the SDK
	InnerLogCode string `json:"inner_log_code,omitempty"` // dnsidlog.VerificationError code
	FetchKind    string `json:"fetch_kind,omitempty"`     // c2sptlog.ResourceFetchErrorKind
	HTTPStatus   int    `json:"http_status,omitempty"`    // from a ResourceFetchError
	Category     string `json:"category,omitempty"`       // argument | validation | parse | context_deadline | context_canceled
}

func bp(b bool) *bool { return &b }

// Of extracts the safe fields.
func Of(err error) Info {
	if err == nil {
		return Info{}
	}
	in := Info{Type: fmt.Sprintf("%T", err)}
	var ve *dnsid.VerificationError
	if errors.As(err, &ve) {
		in.Code, in.Transient = string(ve.Code()), bp(ve.Transient())
	}
	var le *dnsidlog.VerificationError
	if errors.As(err, &le) {
		in.InnerLogCode = le.Code()
	}
	var fe *c2sptlog.ResourceFetchError
	if errors.As(err, &fe) {
		in.FetchKind, in.HTTPStatus = string(fe.Kind), fe.HTTPStatus
		if in.Transient == nil {
			in.Transient = bp(fe.Transient())
		}
	}
	var ae *dnsid.ArgumentError
	var va *dnsid.ValidationError
	var pe *dnsid.ParseError
	switch {
	case errors.As(err, &ae):
		in.Category = "argument"
	case errors.As(err, &va):
		in.Category = "validation"
	case errors.As(err, &pe):
		in.Category = "parse"
	case errors.Is(err, context.DeadlineExceeded):
		in.Category = "context_deadline"
	case errors.Is(err, context.Canceled):
		in.Category = "context_canceled"
	}
	return in
}

// String is a one-line rendering of the safe fields.
func (in Info) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "type=%s", in.Type)
	if in.Code != "" {
		fmt.Fprintf(&b, " code=%s", in.Code)
	}
	if in.Transient != nil {
		fmt.Fprintf(&b, " transient=%v", *in.Transient)
	}
	if in.InnerLogCode != "" {
		fmt.Fprintf(&b, " inner_log_code=%s", in.InnerLogCode)
	}
	if in.FetchKind != "" {
		fmt.Fprintf(&b, " fetch_kind=%s", in.FetchKind)
	}
	if in.HTTPStatus != 0 {
		fmt.Fprintf(&b, " http_status=%d", in.HTTPStatus)
	}
	if in.Category != "" {
		fmt.Fprintf(&b, " category=%s", in.Category)
	}
	return b.String()
}
