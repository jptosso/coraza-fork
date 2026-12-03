// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package experimental_test

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

func runRuleErrorTx(t *testing.T, directives, uri string) *recordingSink {
	t.Helper()
	sink := &recordingSink{}
	cfg := coraza.NewWAFConfig().WithDirectives(directives)
	cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransactionWithID("re-1")
	tx.ProcessURI(uri, "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	_ = tx.Close()
	return sink
}

// TestTelemetrySink_RuleError: a transformation error emits one rule_error
// event per rule evaluation, with the rule ID, however many arguments failed.
func TestTelemetrySink_RuleError(t *testing.T) {
	sink := runRuleErrorTx(t, `
		SecRuleEngine On
		SecRule ARGS "@rx ." "id:300,phase:1,pass,nolog,t:hexDecode"
	`, "/?a=zzz&b=yyy&c=xxx")

	got := engineEventsOfKind(sink, plugintypes.EngineEventRuleError)
	if len(got) != 1 {
		t.Fatalf("want 1 rule_error event for 3 failing arguments, got %d: %+v", len(got), sink.errors)
	}
	ev := got[0]
	if ev.RuleID != 300 {
		t.Errorf("rule id = %d, want 300", ev.RuleID)
	}
	if ev.Err == nil {
		t.Error("rule_error must carry the transformation error")
	}
	if ev.Phase != types.PhaseRequestHeaders {
		t.Errorf("phase = %s", ev.Phase)
	}
	if ev.TransactionID != "re-1" || ev.Context == nil {
		t.Errorf("tx id %q, context nil: %v", ev.TransactionID, ev.Context == nil)
	}
}

// TestTelemetrySink_RuleError_ChainUsesParentID: a failing transformation in a
// chained rule reports the chain's parent rule ID.
func TestTelemetrySink_RuleError_ChainUsesParentID(t *testing.T) {
	sink := runRuleErrorTx(t, `
		SecRuleEngine On
		SecRule REQUEST_URI "@rx ." "id:301,phase:1,pass,nolog,chain"
			SecRule ARGS "@rx ." "t:hexDecode"
	`, "/?a=zzz")

	got := engineEventsOfKind(sink, plugintypes.EngineEventRuleError)
	if len(got) != 1 || got[0].RuleID != 301 {
		t.Fatalf("want 1 rule_error for rule 301, got %+v", got)
	}
}

// TestTelemetrySink_RuleError_NoneWhenValid: valid input emits nothing.
func TestTelemetrySink_RuleError_NoneWhenValid(t *testing.T) {
	sink := runRuleErrorTx(t, `
		SecRuleEngine On
		SecRule ARGS "@rx ." "id:302,phase:1,pass,nolog,t:hexDecode"
	`, "/?a=414243")

	if got := engineEventsOfKind(sink, plugintypes.EngineEventRuleError); len(got) != 0 {
		t.Fatalf("want no rule_error, got %+v", got)
	}
}
