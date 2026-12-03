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

// txVarsSink records the TX values it is asked to read, and the order of
// the close-time calls.
type txVarsSink struct {
	recordingSink
	keys   []string
	got    map[string][]string
	order  []string
	panics bool
}

func (s *txVarsSink) OnTXVariables(ev plugintypes.TXVariablesEvent) {
	s.mu.Lock()
	s.order = append(s.order, "tx_variables")
	if s.got == nil {
		s.got = map[string][]string{}
	}
	for _, k := range s.keys {
		s.got[k] = ev.TX.Get(k)
	}
	s.mu.Unlock()
	if s.panics {
		panic("sink bug")
	}
}

func (s *txVarsSink) OnTransaction(ev plugintypes.TransactionEvent) {
	s.recordingSink.OnTransaction(ev)
	if ev.Kind == plugintypes.TransactionEventFinish {
		s.mu.Lock()
		s.order = append(s.order, "finish")
		s.mu.Unlock()
	}
}

const anomalyRules = `
	SecRuleEngine On
	SecAction "id:900,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold=5"
	SecRule ARGS "@contains attack" "id:942100,phase:2,pass,nolog,setvar:tx.inbound_anomaly_score=+5"
	SecRule ARGS "@contains probe" "id:913100,phase:2,pass,nolog,setvar:tx.inbound_anomaly_score=+2"
`

func runAnomalyTx(t *testing.T, waf coraza.WAF, query string) {
	t.Helper()
	tx := waf.NewTransaction()
	tx.ProcessURI("/?"+query, "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	_ = tx.Close()
}

// TestTelemetrySink_TXVariables: a TXVariablesSink reads TX values (here an
// anomaly score and its threshold) before they are reset, once per
// transaction, before Finish. Keys are case-insensitive.
func TestTelemetrySink_TXVariables(t *testing.T) {
	sink := &txVarsSink{keys: []string{"inbound_anomaly_score", "INBOUND_ANOMALY_SCORE_THRESHOLD", "not_set"}}
	cfg := experimental.WAFConfigWithTelemetrySink(coraza.NewWAFConfig().WithDirectives(anomalyRules), sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runAnomalyTx(t, waf, "a=attack&b=probe")

	if got := sink.got["inbound_anomaly_score"]; len(got) != 1 || got[0] != "7" {
		t.Errorf("inbound_anomaly_score = %v, want [7]", got)
	}
	if got := sink.got["INBOUND_ANOMALY_SCORE_THRESHOLD"]; len(got) != 1 || got[0] != "5" {
		t.Errorf("threshold = %v, want [5]", got)
	}
	if got := sink.got["not_set"]; got != nil {
		t.Errorf("unset key = %v, want nil", got)
	}
	if len(sink.order) != 2 || sink.order[0] != "tx_variables" || sink.order[1] != "finish" {
		t.Errorf("close-time order = %v, want [tx_variables finish]", sink.order)
	}
}

// TestTelemetrySink_TXVariables_PanicLeavesCleanTransaction: a panicking
// TXVariablesSink does not leave TX values in the pooled transaction; the
// panic still reaches the caller of Close, and Finish is still delivered.
func TestTelemetrySink_TXVariables_PanicLeavesCleanTransaction(t *testing.T) {
	sink := &txVarsSink{keys: []string{"inbound_anomaly_score"}, panics: true}
	cfg := experimental.WAFConfigWithTelemetrySink(coraza.NewWAFConfig().WithDirectives(anomalyRules), sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}

	func() {
		defer func() {
			if r := recover(); r != "sink bug" {
				t.Errorf("recovered %v, want the sink's panic", r)
			}
		}()
		runAnomalyTx(t, waf, "a=attack")
	}()
	if n := len(sink.order); n != 2 || sink.order[1] != "finish" {
		t.Fatalf("finish must still be delivered after a panic, order = %v", sink.order)
	}

	// The next transaction (very likely the same pooled object) starts with
	// no score: the reset ran before the panic propagated.
	sink.panics = false
	runAnomalyTx(t, waf, "a=nothing")
	if got := sink.got["inbound_anomaly_score"]; got != nil {
		t.Errorf("score leaked into the next transaction: %v", got)
	}
}

// TestTelemetrySink_TXVariables_NotImplemented: a sink without the extension
// works as before.
func TestTelemetrySink_TXVariables_NotImplemented(t *testing.T) {
	sink := &recordingSink{}
	cfg := experimental.WAFConfigWithTelemetrySink(coraza.NewWAFConfig().WithDirectives(anomalyRules), sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	runAnomalyTx(t, waf, "a=attack")
	if last := sink.transactions[len(sink.transactions)-1]; last.Kind != plugintypes.TransactionEventFinish {
		t.Fatalf("last event = %s", last.Kind)
	}
}

// txInterruptionSink records the interruption handed to OnTXVariables.
type txInterruptionSink struct {
	recordingSink
	calls        int
	interruption *types.Interruption
}

func (s *txInterruptionSink) OnTXVariables(ev plugintypes.TXVariablesEvent) {
	s.calls++
	s.interruption = ev.Interruption
}

// TestTelemetrySink_TXVariables_CarriesInterruption: the event carries the
// transaction's interruption, so a sink can label the values it reads.
func TestTelemetrySink_TXVariables_CarriesInterruption(t *testing.T) {
	sink := &txInterruptionSink{}
	cfg := experimental.WAFConfigWithTelemetrySink(coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny,status:403"
	`), sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	_ = tx.Close()
	if sink.calls != 1 || sink.interruption == nil || sink.interruption.RuleID != 1 {
		t.Fatalf("calls=%d interruption=%+v", sink.calls, sink.interruption)
	}
}
