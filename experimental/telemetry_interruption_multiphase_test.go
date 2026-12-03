// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.multiphase_evaluation

package experimental_test

import (
	"testing"

	"github.com/corazawaf/coraza/v3/types"
)

// TestTelemetrySink_AnticipatedDenyIsEnforced: under multiphase evaluation a
// phase:5 deny on REQUEST_URI runs in phase 1 and blocks there, so the match
// is enforced and the interruption phase is request_headers.
func TestTelemetrySink_AnticipatedDenyIsEnforced(t *testing.T) {
	sink := &recordingSink{}
	runAllPhases(t, `
		SecRuleEngine On
		SecRule REQUEST_URI "@contains /test" "id:5,phase:5,deny,status:403"
	`, "x", sink)

	if len(sink.matches) != 1 {
		t.Fatalf("want 1 match, got %d", len(sink.matches))
	}
	if m := sink.matches[0]; m.Phase != types.PhaseRequestHeaders || !m.Enforced {
		t.Errorf("match phase=%s enforced=%v", m.Phase, m.Enforced)
	}
	if fin := finishEvent(t, sink); fin.InterruptionPhase != types.PhaseRequestHeaders {
		t.Errorf("finish interruption phase = %s", fin.InterruptionPhase)
	}
}
