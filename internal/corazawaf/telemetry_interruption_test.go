// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"testing"

	"github.com/corazawaf/coraza/v3/types"
)

// TestInterruptionPhaseResetOnPoolReuse: a pooled transaction does not keep
// the interruption phase of the request it served before.
func TestInterruptionPhaseResetOnPoolReuse(t *testing.T) {
	waf := NewWAF()
	waf.RuleEngine = types.RuleEngineOn
	for i := 0; i < 1000; i++ {
		tx := waf.NewTransaction()
		tx.lastPhase = types.PhaseRequestHeaders
		tx.Interrupt(&types.Interruption{RuleID: 1, Action: "deny", Status: 403})
		if tx.interruptionPhase != types.PhaseRequestHeaders {
			t.Fatalf("interruptionPhase = %s, want request_headers", tx.interruptionPhase)
		}
		_ = tx.Close()

		next := waf.NewTransaction()
		reused := next == tx
		phase := next.interruptionPhase
		_ = next.Close()
		if reused {
			if phase != types.PhaseUnknown {
				t.Fatalf("pooled transaction kept interruptionPhase = %s", phase)
			}
			return
		}
	}
	t.Skip("the pool never handed the same transaction back")
}
