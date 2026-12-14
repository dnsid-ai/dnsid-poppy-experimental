// Package startup is the Phase 3D (C4-IR-3) bounded readiness wait for the
// receiver's DNSid SDK initialisation. The T2 relay joins the receiver's
// network namespace, so it starts after the receiver; the SDK fetches the log
// policy during construction and must wait for the relay.
//
// Contract: an explicit overall deadline; each attempt bounded by its own
// timeout and by the overall deadline (even if the attempt ignores its
// context); permanent configuration errors stop immediately; retryable
// dependency failures are retried with a fixed backoff; the caller serves
// nothing until Wait returns success, and exits (fail closed) otherwise.
// Diagnostics carry typed safe fields only (safediag), never message text.
package startup

import (
	"context"
	"errors"
	"fmt"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/safediag"
)

// Options bound the wait.
type Options struct {
	Deadline       time.Duration // overall bound (default 60 s)
	AttemptTimeout time.Duration // per attempt (default 10 s)
	Backoff        time.Duration // between attempts (default 1 s)
	Logf           func(format string, args ...any)
}

// ErrPermanent wraps a configuration error that retrying cannot fix.
var ErrPermanent = errors.New("permanent configuration error")

// ErrNotReady is returned when the deadline passes without success.
var ErrNotReady = errors.New("dependency not ready before the startup deadline")

// Class is the retry classification of an initialisation error.
type Class string

const (
	Permanent Class = "permanent"
	Retryable Class = "retryable"
)

// Classify uses only types and SDK flags:
//
//	permanent: *dnsid.ArgumentError, *dnsid.ValidationError, *dnsid.ParseError,
//	           *dnsid.VerificationError with Transient()==false,
//	           any error with Transient()==false that is one of the above
//	retryable: Transient()==true, context deadline/cancel of an attempt,
//	           and any error not positively classified (bounded by the
//	           deadline; the outcome on timeout is still fail-closed)
func Classify(err error) Class {
	var ae *dnsid.ArgumentError
	var va *dnsid.ValidationError
	var pe *dnsid.ParseError
	if errors.As(err, &ae) || errors.As(err, &va) || errors.As(err, &pe) {
		return Permanent
	}
	var ve *dnsid.VerificationError
	if errors.As(err, &ve) && !ve.Transient() {
		return Permanent
	}
	return Retryable
}

// Sanitize renders an error for logs from explicitly safe typed fields only
// (Phase 3E B2): no error message text, because truncation is not redaction.
func Sanitize(err error) string {
	return fmt.Sprintf("%s class=%s", safediag.Of(err), Classify(err))
}

// Wait calls attempt until it succeeds, a permanent error occurs, the overall
// deadline passes or ctx is cancelled.
func Wait[T any](ctx context.Context, o Options, attempt func(context.Context) (T, error)) (T, error) {
	if o.Deadline <= 0 {
		o.Deadline = 60 * time.Second
	}
	if o.AttemptTimeout <= 0 {
		o.AttemptTimeout = 10 * time.Second
	}
	if o.Backoff <= 0 {
		o.Backoff = time.Second
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	var zero T
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, o.Deadline)
	defer cancel()
	type res struct {
		v   T
		err error
	}
	for n := 1; ; n++ {
		actx, acancel := context.WithTimeout(ctx, o.AttemptTimeout)
		ch := make(chan res, 1)
		go func() { v, err := attempt(actx); ch <- res{v, err} }()
		var r res
		select {
		case r = <-ch:
		case <-actx.Done(): // the attempt ignored its context: abandon it
			r = res{err: fmt.Errorf("attempt %d: %w", n, actx.Err())}
		}
		acancel()
		if r.err == nil {
			// Phase 3E B2: success is returned only if the overall deadline
			// has not passed and the caller has not cancelled, checked
			// immediately before returning.
			if err := ctx.Err(); err != nil {
				o.Logf("startup: attempt %d succeeded after the deadline or cancellation; discarded", n)
				if errors.Is(err, context.Canceled) {
					return zero, fmt.Errorf("startup cancelled after %d attempts: %w", n, err)
				}
				return zero, fmt.Errorf("%w (%s, %d attempts; late success discarded)", ErrNotReady, o.Deadline, n)
			}
			o.Logf("startup: ready after %d attempt(s), %s", n, time.Since(start).Round(time.Millisecond))
			return r.v, nil
		}
		if Classify(r.err) == Permanent {
			o.Logf("startup: attempt %d: %s; not retrying", n, Sanitize(r.err))
			return zero, fmt.Errorf("%w: %s", ErrPermanent, Sanitize(r.err))
		}
		o.Logf("startup: attempt %d not ready: %s", n, Sanitize(r.err))
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return zero, fmt.Errorf("startup cancelled after %d attempts: %w", n, ctx.Err())
			}
			return zero, fmt.Errorf("%w (%s, %d attempts)", ErrNotReady, o.Deadline, n)
		case <-time.After(o.Backoff):
		}
	}
}
