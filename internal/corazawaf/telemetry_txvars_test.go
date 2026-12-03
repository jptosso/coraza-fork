// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"runtime"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type panickingTXSink struct {
	seen     []string
	finished bool
	goexit   bool
}

func (*panickingTXSink) OnEngineReady(plugintypes.EngineReadyEvent) {}
func (s *panickingTXSink) OnTransaction(ev plugintypes.TransactionEvent) {
	if ev.Kind == plugintypes.TransactionEventFinish {
		s.finished = true
	}
}
func (*panickingTXSink) OnRuleMatch(plugintypes.RuleMatchEvent) {}
func (*panickingTXSink) OnEngineError(plugintypes.EngineEvent)  {}
func (s *panickingTXSink) OnTXVariables(ev plugintypes.TXVariablesEvent) {
	s.seen = ev.TX.Get("inbound_anomaly_score")
	if s.goexit {
		runtime.Goexit()
	}
	panic("sink bug")
}

// TestTelemetryTXVariablesPanicResetsTransaction: the TX values are visible
// to the sink, and a panic in the sink still lets Close reset them before
// the panic propagates.
func TestTelemetryTXVariablesPanicResetsTransaction(t *testing.T) {
	waf := NewWAF()
	sink := &panickingTXSink{}
	waf.SetTelemetrySink(sink)
	tx := waf.NewTransaction()
	tx.variables.tx.Set("inbound_anomaly_score", []string{"7"})

	func() {
		defer func() {
			if r := recover(); r != "sink bug" {
				t.Errorf("recovered %v, want the sink's panic", r)
			}
		}()
		_ = tx.Close()
	}()

	if len(sink.seen) != 1 || sink.seen[0] != "7" {
		t.Errorf("sink saw %v, want [7]", sink.seen)
	}
	if got := tx.variables.tx.Get("inbound_anomaly_score"); got != nil {
		t.Errorf("TX not reset after a sink panic: %v", got)
	}
	if !sink.finished {
		t.Error("Finish must still be delivered")
	}
}

// TestTelemetryTXVariablesGoexitResetsTransaction: a sink that leaves through
// runtime.Goexit (t.FailNow in a test sink does) still leaves a reset
// transaction and gets Finish.
func TestTelemetryTXVariablesGoexitResetsTransaction(t *testing.T) {
	waf := NewWAF()
	sink := &panickingTXSink{goexit: true}
	waf.SetTelemetrySink(sink)
	tx := waf.NewTransaction()
	tx.variables.tx.Set("inbound_anomaly_score", []string{"7"})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = tx.Close()
	}()
	<-done

	if len(sink.seen) != 1 || sink.seen[0] != "7" {
		t.Errorf("sink saw %v, want [7]", sink.seen)
	}
	if got := tx.variables.tx.Get("inbound_anomaly_score"); got != nil {
		t.Errorf("TX not reset after a sink Goexit: %v", got)
	}
	if !sink.finished {
		t.Error("Finish must still be delivered")
	}
}
