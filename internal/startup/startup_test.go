package startup

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
)

var notReady = &c2sptlog.ResourceFetchError{TransientFailure: true, Cause: errors.New("connection refused")}

func opts() Options {
	return Options{Deadline: 600 * time.Millisecond, AttemptTimeout: 100 * time.Millisecond, Backoff: 20 * time.Millisecond}
}

func TestLateDependencySucceeds(t *testing.T) {
	n := 0
	v, err := Wait(context.Background(), opts(), func(context.Context) (string, error) {
		n++
		if n < 4 {
			return "", notReady
		}
		return "idm", nil
	})
	if err != nil || v != "idm" || n != 4 {
		t.Fatalf("got %q %v after %d", v, err, n)
	}
	t.Logf("ROW startup relay-starts-late [PASS] ready after %d attempts", n)
}

func TestNeverReadyFailsClosedWithinBound(t *testing.T) {
	o := opts()
	start := time.Now()
	_, err := Wait(context.Background(), o, func(context.Context) (int, error) { return 0, notReady })
	el := time.Since(start)
	if !errors.Is(err, ErrNotReady) || el > o.Deadline+o.Backoff+100*time.Millisecond {
		t.Fatalf("err %v after %s", err, el)
	}
	t.Logf("ROW startup relay-never-starts [PASS] %v after %s (bound %s)", err, el.Round(time.Millisecond), o.Deadline)
}

func TestHangingAttemptBounded(t *testing.T) {
	o := opts()
	start := time.Now()
	_, err := Wait(context.Background(), o, func(context.Context) (int, error) { select {} })
	el := time.Since(start)
	if !errors.Is(err, ErrNotReady) || el > o.Deadline+o.AttemptTimeout+o.Backoff+100*time.Millisecond {
		t.Fatalf("err %v after %s", err, el)
	}
	t.Logf("ROW startup attempt-ignores-context [PASS] bounded at %s", el.Round(time.Millisecond))
}

func TestPermanentStopsImmediately(t *testing.T) {
	for name, perm := range map[string]error{
		"ArgumentError":            dnsid.NewArgumentError("dnsid: invalid VerificationConfig", nil),
		"ValidationError":          dnsid.NewValidationError("dnsid: bad registry url", nil),
		"ParseError":               dnsid.NewParseError("dnsid: malformed log reference", nil),
		"non-transient tls_error":  dnsid.NewVerificationError(dnsid.VerificationCodeTLSError, false, "x509: unknown authority", nil),
	} {
		n := 0
		start := time.Now()
		_, err := Wait(context.Background(), opts(), func(context.Context) (int, error) { n++; return 0, perm })
		if !errors.Is(err, ErrPermanent) || n != 1 || time.Since(start) > 50*time.Millisecond {
			t.Fatalf("%s: err %v attempts %d", name, err, n)
		}
		t.Logf("ROW startup permanent %-24s [PASS] rejected after 1 attempt", name)
	}
}

func TestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	o := opts()
	o.Deadline = 10 * time.Second
	start := time.Now()
	_, err := Wait(ctx, o, func(context.Context) (int, error) { return 0, notReady })
	if !errors.Is(err, context.Canceled) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("not cancelled: %v", err)
	}
	t.Logf("ROW startup context-cancellation [PASS] %v", err)
}

func TestClassify(t *testing.T) {
	if Classify(notReady) != Retryable || Classify(context.DeadlineExceeded) != Retryable ||
		Classify(dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "x", nil)) != Retryable ||
		Classify(errors.New("untyped")) != Retryable {
		t.Fatal("retryable misclassified")
	}
	if s := Sanitize(notReady); len(s) > 300 {
		t.Fatal("unbounded diagnostic")
	}
}

// An attempt that completes successfully only at (or after) the
// overall deadline, or after cancellation, is never returned as success.
func TestLateSuccessAtDeadlineDiscarded(t *testing.T) {
	for i := 0; i < 20; i++ {
		o := Options{Deadline: 50 * time.Millisecond, AttemptTimeout: 200 * time.Millisecond, Backoff: 10 * time.Millisecond}
		ctx, cancel := context.WithCancel(context.Background())
		_, err := Wait(ctx, o, func(actx context.Context) (string, error) {
			<-actx.Done() // returns success exactly when the deadline fires
			return "idm", nil
		})
		cancel()
		if err == nil {
			t.Fatalf("iteration %d: success returned after the deadline", i)
		}
	}
	// Cancellation racing a successful attempt.
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		_, err := Wait(ctx, opts(), func(actx context.Context) (string, error) {
			cancel()
			return "idm", nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d: success returned after cancellation: %v", i, err)
		}
	}
	t.Logf("ROW startup late-success-discarded [PASS] 20 deadline races and 20 cancellation races: never success")
}

func TestSanitizeHasNoMessageText(t *testing.T) {
	err := dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "Bearer tok_SECRET at https://x/?k=SECRET", errors.New("SECRET"))
	if s := Sanitize(err); strings.Contains(s, "SECRET") || strings.Contains(s, "Bearer") {
		t.Fatalf("leak: %s", s)
	} else {
		t.Logf("ROW startup sanitize-typed-only [PASS] %s", s)
	}
}
