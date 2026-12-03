// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package experimental_test

import (
	"errors"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TestTelemetrySink_ConstructionErrors: NewWAF failures reach the sink as
// parse or init events before the error is returned, and OnEngineReady is
// not called.
func TestTelemetrySink_ConstructionErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  coraza.WAFConfig
		want plugintypes.EngineEventKind
	}{
		{
			name: "directive parse error",
			cfg:  coraza.NewWAFConfig().WithDirectives(`SecRule ARGS "@rx a" "id:1,phase:1,nosuchaction"`),
			want: plugintypes.EngineEventParse,
		},
		{
			name: "validation error",
			cfg:  coraza.NewWAFConfig().WithRequestBodyLimit(0),
			want: plugintypes.EngineEventInit,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			_, err := coraza.NewWAF(experimental.WAFConfigWithTelemetrySink(tc.cfg, sink))
			if err == nil {
				t.Fatal("want NewWAF to fail")
			}
			if len(sink.errors) != 1 {
				t.Fatalf("want 1 engine event, got %+v", sink.errors)
			}
			ev := sink.errors[0]
			if ev.Kind != tc.want {
				t.Errorf("kind = %s, want %s", ev.Kind, tc.want)
			}
			if ev.Err != err {
				t.Errorf("event err %v, returned err %v", ev.Err, err)
			}
			if ev.TransactionID != "" {
				t.Errorf("construction event must have no transaction: %+v", ev)
			}
			if len(sink.readyEvents) != 0 {
				t.Errorf("OnEngineReady must not fire for a failed WAF")
			}
		})
	}

	// A successful construction emits no engine error.
	sink := &recordingSink{}
	if _, err := coraza.NewWAF(experimental.WAFConfigWithTelemetrySink(coraza.NewWAFConfig(), sink)); err != nil {
		t.Fatal(err)
	}
	if len(sink.errors) != 0 || len(sink.readyEvents) != 1 {
		t.Fatalf("errors=%d ready=%d", len(sink.errors), len(sink.readyEvents))
	}
}

type failingAuditWriter struct{}

func (failingAuditWriter) Init(plugintypes.AuditLogConfig) error { return nil }
func (failingAuditWriter) Write(plugintypes.AuditLog) error {
	return errors.New("audit sink unavailable")
}
func (failingAuditWriter) Close() error { return nil }

// TestTelemetrySink_AuditLogWriteFailure: an audit log write error is a
// transaction-time engine error.
func TestTelemetrySink_AuditLogWriteFailure(t *testing.T) {
	plugins.RegisterAuditLogWriter("telemetry_test_failing", func() plugintypes.AuditLogWriter {
		return failingAuditWriter{}
	})
	sink := &recordingSink{}
	cfg := coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecAuditEngine On
		SecAuditLogType telemetry_test_failing
	`)
	waf, err := coraza.NewWAF(experimental.WAFConfigWithTelemetrySink(cfg, sink))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransactionWithID("audit-1")
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	_ = tx.Close()

	var got []plugintypes.EngineEvent
	for _, e := range sink.errors {
		if e.Kind == plugintypes.EngineEventTransaction {
			got = append(got, e)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want 1 transaction engine event, got %+v", sink.errors)
	}
	if got[0].TransactionID != "audit-1" || got[0].Err == nil {
		t.Errorf("event = %+v", got[0])
	}
}

// TestTelemetrySink_TypedNilSink: a nil pointer passed as the sink is treated
// as no sink instead of panicking in NewWAF.
func TestTelemetrySink_TypedNilSink(t *testing.T) {
	var sink *recordingSink
	cfg := coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"
	`)
	waf, err := coraza.NewWAF(experimental.WAFConfigWithTelemetrySink(cfg, sink))
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	if it := tx.ProcessRequestHeaders(); it == nil {
		t.Error("rules must still run")
	}
	tx.ProcessLogging()
	_ = tx.Close()
}

// TestTelemetrySink_PerRuleTimingToggleReportsEffect: enabling per-rule
// timing reports false when nothing can receive the events.
func TestTelemetrySink_PerRuleTimingToggleReportsEffect(t *testing.T) {
	newWAF := func(sink plugintypes.TelemetrySink) coraza.WAF {
		cfg := coraza.NewWAFConfig()
		if sink != nil {
			cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
		}
		waf, err := coraza.NewWAF(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return waf
	}
	tests := []struct {
		name string
		sink plugintypes.TelemetrySink
		want bool
	}{
		{"no sink", nil, false},
		{"sink without RuleTimingSink", &basicOnlySink{}, false},
		{"sink with RuleTimingSink", &recordingSink{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf := newWAF(tc.sink)
			if got := experimental.WAFEnablePerRuleTiming(waf, true); got != tc.want {
				t.Errorf("enable returned %v, want %v", got, tc.want)
			}
			if !experimental.WAFEnablePerRuleTiming(waf, false) {
				t.Error("disable must always be honoured")
			}
		})
	}
}
