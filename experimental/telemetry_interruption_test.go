// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package experimental_test

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

func finishEvent(t *testing.T, s *recordingSink) plugintypes.TransactionEvent {
	t.Helper()
	last := s.transactions[len(s.transactions)-1]
	if last.Kind != plugintypes.TransactionEventFinish {
		t.Fatalf("last event is %s, not finish", last.Kind)
	}
	return last
}

// TestTelemetrySink_InterruptionPhase: the phase in which the interruption
// was raised travels with it.
func TestTelemetrySink_InterruptionPhase(t *testing.T) {
	tests := []struct {
		name string
		rule string
		want types.RulePhase
	}{
		{"request headers", `SecRule REQUEST_URI "@contains /test" "id:1,phase:1,deny,status:403"`, types.PhaseRequestHeaders},
		{"request body", `SecRule REQUEST_BODY "@contains x" "id:2,phase:2,deny,status:403"`, types.PhaseRequestBody},
		{"response headers", `SecRule RESPONSE_STATUS "@streq 200" "id:3,phase:3,deny,status:403"`, types.PhaseResponseHeaders},
		{"no interruption", `SecRule REQUEST_URI "@contains /nomatch" "id:4,phase:1,deny,status:403"`, types.PhaseUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			runAllPhases(t, "SecRuleEngine On\nSecRequestBodyAccess On\n"+tc.rule, "x", sink)
			fin := finishEvent(t, sink)
			if fin.InterruptionPhase != tc.want {
				t.Errorf("interruption phase = %s, want %s", fin.InterruptionPhase, tc.want)
			}
			if (fin.Interruption != nil) != (tc.want != types.PhaseUnknown) {
				t.Errorf("interruption = %+v", fin.Interruption)
			}
			for _, m := range sink.matches {
				if m.Action == "deny" && !m.Enforced {
					t.Errorf("deny in %s must be enforced", m.Phase)
				}
			}
		})
	}
}

// TestTelemetrySink_RejectedBodyInterruptionPhase: a body refused by the
// Reject limit action reports the body phase.
func TestTelemetrySink_RejectedBodyInterruptionPhase(t *testing.T) {
	sink := &recordingSink{}
	waf := newTruncationWAF(t, `
		SecRuleEngine On
		SecRequestBodyAccess On
		SecRequestBodyLimit 16
		SecRequestBodyLimitAction Reject
	`, sink)
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "POST", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody([]byte("a=veryLongValueBeyondTheLimit")); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	_ = tx.Close()

	fin := finishEvent(t, sink)
	if fin.Interruption == nil || fin.Interruption.Status != 413 || fin.InterruptionPhase != types.PhaseRequestBody {
		t.Errorf("finish: interruption=%+v phase=%s", fin.Interruption, fin.InterruptionPhase)
	}
}

// TestTelemetrySink_RejectedResponseBodyInterruptionPhase: a response body
// refused by the Reject limit action reports the response body phase.
func TestTelemetrySink_RejectedResponseBodyInterruptionPhase(t *testing.T) {
	sink := &recordingSink{}
	waf := newTruncationWAF(t, `
		SecRuleEngine On
		SecResponseBodyAccess On
		SecResponseBodyMimeType text/plain
		SecResponseBodyLimit 16
		SecResponseBodyLimitAction Reject
	`, sink)
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.AddResponseHeader("Content-Type", "text/plain")
	tx.ProcessResponseHeaders(200, "HTTP/1.1")
	it, _, err := tx.WriteResponseBody([]byte("a response body longer than sixteen bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if it == nil || it.Status != 500 {
		t.Fatalf("want a 500 interruption, got %+v", it)
	}
	tx.ProcessLogging()
	_ = tx.Close()

	fin := finishEvent(t, sink)
	if fin.Interruption == nil || fin.InterruptionPhase != types.PhaseResponseBody {
		t.Errorf("finish: interruption=%+v phase=%s", fin.Interruption, fin.InterruptionPhase)
	}
}
