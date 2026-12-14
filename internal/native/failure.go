package native

// Failure is a native rejection: an HTTP status, the error code for the JSON
// body, a trace reason (never sent to the client) and an optional Retry-After.
type Failure struct {
	Status     int
	Code       string
	Reason     string
	RetryAfter int
	Detail     string // trace only (never sent to the client)
}

func fail(status int, code, reason string) *Failure {
	return &Failure{Status: status, Code: code, Reason: reason}
}

func invalid(reason string) *Failure { return fail(400, "invalid_session", reason) }

func unavailable(reason string, retry int) *Failure {
	if retry < 1 {
		retry = 1
	}
	return &Failure{Status: 503, Code: "temporarily_unavailable", Reason: reason, RetryAfter: retry}
}
