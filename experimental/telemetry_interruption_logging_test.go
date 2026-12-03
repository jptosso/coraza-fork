// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.multiphase_evaluation

package experimental_test

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

func phaseEndEvent(t *testing.T, s *recordingSink, phase types.RulePhase) plugintypes.TransactionEvent {
	t.Helper()
	for _, ev := range s.transactions {
		if ev.Kind == plugintypes.TransactionEventPhaseEnd && ev.Phase == phase {
			return ev
		}
	}
	t.Fatalf("no phase_end for %s", phase)
	return plugintypes.TransactionEvent{}
}

// With multiphase evaluation a phase:5 rule on REQUEST_URI is evaluated as
// soon as REQUEST_URI is available, in phase 1, where its deny is enforced.
// These tests cover the default build; the multiphase counterpart is in
// telemetry_interruption_multiphase_test.go.

// TestTelemetrySink_LoggingPhaseDenyIsNotEnforced: a deny in the logging
// phase cannot block, so its match reports Enforced=false and the Finish
// event says the interruption came from the logging phase.
func TestTelemetrySink_LoggingPhaseDenyIsNotEnforced(t *testing.T) {
	sink := &recordingSink{}
	runAllPhases(t, `
		SecRuleEngine On
		SecRule REQUEST_URI "@contains /test" "id:5,phase:5,deny,status:403"
	`, "x", sink)

	if len(sink.matches) != 1 {
		t.Fatalf("want 1 match, got %d", len(sink.matches))
	}
	m := sink.matches[0]
	if m.Action != "deny" || m.Phase != types.PhaseLogging {
		t.Fatalf("match action=%q phase=%s", m.Action, m.Phase)
	}
	if m.Enforced {
		t.Error("a logging-phase deny must report Enforced=false")
	}
	fin := finishEvent(t, sink)
	if fin.Interruption == nil || fin.Interruption.RuleID != 5 {
		t.Fatalf("finish interruption = %+v", fin.Interruption)
	}
	if fin.InterruptionPhase != types.PhaseLogging {
		t.Errorf("finish interruption phase = %s, want logging", fin.InterruptionPhase)
	}
}

// TestTelemetrySink_LoggingPhaseDenyReplacesEarlierInterruption pins the
// engine's current behaviour: a logging-phase deny replaces the interruption
// a connector already acted on. Finish reports the replacement, with its
// phase; the request-headers PhaseEnd still carries the original.
func TestTelemetrySink_LoggingPhaseDenyReplacesEarlierInterruption(t *testing.T) {
	sink := &recordingSink{}
	runAllPhases(t, `
		SecRuleEngine On
		SecRule REQUEST_URI "@contains /test" "id:1,phase:1,deny,status:403"
		SecRule REQUEST_URI "@contains /test" "id:5,phase:5,deny,status:406"
	`, "", sink)

	p1 := phaseEndEvent(t, sink, types.PhaseRequestHeaders)
	if p1.Interruption == nil || p1.Interruption.RuleID != 1 || p1.InterruptionPhase != types.PhaseRequestHeaders {
		t.Errorf("phase 1 end: interruption=%+v phase=%s", p1.Interruption, p1.InterruptionPhase)
	}
	fin := finishEvent(t, sink)
	if fin.Interruption == nil || fin.Interruption.RuleID != 5 || fin.InterruptionPhase != types.PhaseLogging {
		t.Errorf("finish: interruption=%+v phase=%s", fin.Interruption, fin.InterruptionPhase)
	}
}
