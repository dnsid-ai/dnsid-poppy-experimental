package acceptance

import (
	"regexp"
	"strings"
)

// expectedDeciding pins, for each in-process row, the deciding checks of its
// sub-cases in order, so that a negative row cannot pass because some other
// check rejected the request. "-" skips a sub-case. Rows absent here (N25:
// concurrent requests) are not pinned.
var expectedDeciding = map[string][]string{
	"N1":   {"native_pass"},
	"N2":   {"native:delegation_signature"},
	"N3":   {"native:session_signature"},
	"N4":   {"native:session_header_poppy_dlg", "native:session_signature", "native:session_header_poppy_dlg", "native:session_signature"},
	"N5":   {"native:session_aud", "native:session_aud"},
	"N6":   {"native:delegation_exp", "native:delegation_lifetime"},
	"N7":   {"native_pass", "native:replay"},
	"N8":   {"native:version_missing_or_multiple", "native:version_incompatible", "native:version_missing_or_multiple", "native_pass"},
	"N9":   {"native_pass"},
	"N10":  {"native:delegation_unknown_kid"}, // the 1536-bit key is not a usable candidate
	"N11":  {"native:session_htm", "native:session_htu", "native:session_htu", "native:session_iat", "native:session_iat", "native:session_iat"},
	"N12":  {"access_token:access_token_not_issued", "native:session_ath"},
	"N13":  {"native:session_ath"},
	"N14":  {"native:session_header_multiple", "native:session_header_multiple"},
	"N15":  {"native:duplicate_member", "native:duplicate_member", "native:duplicate_member"},
	"N16":  {"native:duplicate_member", "native:client_metadata_json", "native:jwks_json"},
	"N17":  {"native:session_alg", "native:session_alg", "native:session_alg"},
	"N18":  {"native_pass"},
	"N19":  {"native:delegation_signature"},
	"N20":  {"native:fetch_redirect", "native:client_metadata_jwks_uri"},
	"N21":  {"native_pass"},
	"N24":  {"native_pass"},
	"N26":  {"native_pass", "native:session_signature"},
	"N34":  {"native:fetch_tls"},
	"N35a": {"native:fetch_too_large"},
	"N37":  {"native:client_metadata_client_id", "native:client_metadata_jwks_uri", "native:client_metadata_jwks_uri", "native:jwks_private_member"},
	"N41":  {"native_pass", "native_pass", "native_pass"},
	"N42":  {"native:session_signature", "native_pass", "native_pass"},
	"N43":  {"native_pass", "native_pass", "native_pass", "native_pass"},
	"N44":  {"native_pass", "session_state:agent_id_changed"},
	"RX1":  {"extension:extension_disabled"},
	"RX2":  {"extension:extension_disabled"},
	"RX3":  {"extension:extension_disabled"},
	"RX3d": {"extension:extension_disabled"},
	"RX4":  {"native:session_signature"},
	"RX5":  {"native:version_missing_or_multiple"},
	"U1":   {"no_trace"},
}

// With the extension enabled, restricted rows decide differently.
var expectedDecidingExt = map[string][]string{
	"RX3": {"extension:binding_header_members"},
}

var decideRe = regexp.MustCompile(`\((native_pass|no_trace|[a-z_]+:[a-z0-9_]+)\)`)

func checkDeciding(id, detail string, ext bool) (bool, string) {
	want, ok := expectedDeciding[id]
	if ext {
		if w, ok2 := expectedDecidingExt[id]; ok2 {
			want, ok = w, true
		}
	}
	if !ok {
		return true, ""
	}
	var got []string
	for _, m := range decideRe.FindAllStringSubmatch(detail, -1) {
		got = append(got, m[1])
	}
	if len(got) != len(want) {
		return false, "deciding checks " + strings.Join(got, ",") + " want " + strings.Join(want, ",")
	}
	for i := range want {
		if want[i] != "-" && want[i] != got[i] {
			return false, "deciding checks " + strings.Join(got, ",") + " want " + strings.Join(want, ",")
		}
	}
	return true, ""
}
