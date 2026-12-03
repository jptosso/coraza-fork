// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !no_fs_access

package corazawaf

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// engineErrorSink records engine events only.
type engineErrorSink struct {
	mu     sync.Mutex
	errors []plugintypes.EngineEvent
}

func (*engineErrorSink) OnEngineReady(plugintypes.EngineReadyEvent) {}
func (*engineErrorSink) OnTransaction(plugintypes.TransactionEvent) {}
func (*engineErrorSink) OnRuleMatch(plugintypes.RuleMatchEvent)     {}
func (s *engineErrorSink) OnEngineError(ev plugintypes.EngineEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errors = append(s.errors, ev)
}

// TestTelemetryCloseError: an error returned by Transaction.Close is also
// reported to the sink as an EngineEventTransaction.
func TestTelemetryCloseError(t *testing.T) {
	waf := NewWAF()
	sink := &engineErrorSink{}
	waf.SetTelemetrySink(sink)
	tx := waf.NewTransactionWithOptions(Options{ID: "close-1"})
	// A temporary upload file that does not exist makes os.Remove fail.
	tx.variables.filesTmpNames.Add("", filepath.Join(t.TempDir(), "missing"))
	if err := tx.Close(); err == nil {
		t.Fatal("want Close to fail")
	}
	if len(sink.errors) != 1 || sink.errors[0].Kind != plugintypes.EngineEventTransaction {
		t.Fatalf("want 1 transaction engine event, got %+v", sink.errors)
	}
	if sink.errors[0].TransactionID != "close-1" || sink.errors[0].Err == nil {
		t.Errorf("event = %+v", sink.errors[0])
	}
}
