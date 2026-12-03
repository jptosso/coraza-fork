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

func bodyProcessedEvents(s *recordingSink) []plugintypes.TransactionEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []plugintypes.TransactionEvent
	for _, ev := range s.transactions {
		if ev.Kind == plugintypes.TransactionEventBodyProcessed {
			out = append(out, ev)
		}
	}
	return out
}

// TestTelemetrySink_BodyProcessed: each body handed to a body processor
// produces one body_processed event naming the processor, with a nil error on
// success and the processor's error on failure.
func TestTelemetrySink_BodyProcessed(t *testing.T) {
	tests := []struct {
		name        string
		rule        string
		contentType string
		body        string
		wantProc    string
		wantErr     bool
	}{
		{
			name:        "urlencoded ok",
			contentType: "application/x-www-form-urlencoded",
			body:        "a=1&b=2",
			wantProc:    "urlencoded",
		},
		{
			name:        "json ok",
			rule:        `SecRule REQUEST_URI "@rx ." "id:10,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"`,
			contentType: "application/json",
			body:        `{"a":1}`,
			wantProc:    "json",
		},
		{
			name:        "json error",
			rule:        `SecRule REQUEST_URI "@rx ." "id:10,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"`,
			contentType: "application/json",
			body:        `{"a":`,
			wantProc:    "json",
			wantErr:     true,
		},
		{
			name:        "unknown processor",
			rule:        `SecRule REQUEST_URI "@rx ." "id:10,phase:1,pass,nolog,ctl:requestBodyProcessor=nosuchproc"`,
			contentType: "text/plain",
			body:        "x",
			wantProc:    "nosuchproc",
			wantErr:     true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			cfg := coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRequestBodyAccess On\n" + tc.rule)
			cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
			waf, err := coraza.NewWAF(cfg)
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransactionWithID("bp-1")
			tx.ProcessURI("/", "POST", "HTTP/1.1")
			tx.AddRequestHeader("Content-Type", tc.contentType)
			tx.ProcessRequestHeaders()
			if _, _, err := tx.WriteRequestBody([]byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			tx.ProcessLogging()
			_ = tx.Close()

			got := bodyProcessedEvents(sink)
			if len(got) != 1 {
				t.Fatalf("want 1 body_processed event, got %d", len(got))
			}
			ev := got[0]
			if ev.BodyProcessor != tc.wantProc {
				t.Errorf("processor = %q, want %q", ev.BodyProcessor, tc.wantProc)
			}
			if (ev.BodyProcessorErr != nil) != tc.wantErr {
				t.Errorf("err = %v, want error: %v", ev.BodyProcessorErr, tc.wantErr)
			}
			if ev.Phase != types.PhaseRequestBody {
				t.Errorf("phase = %s, want request_body", ev.Phase)
			}
			if ev.TransactionID != "bp-1" || ev.Context == nil {
				t.Errorf("tx id %q, context nil: %v", ev.TransactionID, ev.Context == nil)
			}
			// The processor error is still reported as an engine error as before.
			nErr := 0
			for _, e := range sink.errors {
				if e.Kind == plugintypes.EngineEventBodyProcessor {
					nErr++
				}
			}
			if tc.wantErr && nErr != 1 || !tc.wantErr && nErr != 0 {
				t.Errorf("body_processor engine errors = %d", nErr)
			}
		})
	}
}

// TestTelemetrySink_BodyProcessed_NoProcessor: a body with no processor
// configured produces no body_processed event.
func TestTelemetrySink_BodyProcessed_NoProcessor(t *testing.T) {
	sink := &recordingSink{}
	cfg := coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRequestBodyAccess On")
	cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "text/plain")
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	_ = tx.Close()
	if got := bodyProcessedEvents(sink); len(got) != 0 {
		t.Fatalf("want no body_processed event, got %+v", got)
	}
}

// TestTelemetrySink_BodyProcessed_Response: the response body processor
// reports in the response_body phase.
func TestTelemetrySink_BodyProcessed_Response(t *testing.T) {
	sink := &recordingSink{}
	cfg := coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecResponseBodyAccess On
		SecResponseBodyMimeType application/json
		SecRule RESPONSE_STATUS "@streq 200" "id:20,phase:3,pass,nolog,ctl:responseBodyProcessor=JSON"
	`)
	cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.AddResponseHeader("Content-Type", "application/json")
	tx.ProcessResponseHeaders(200, "HTTP/1.1")
	if _, _, err := tx.WriteResponseBody([]byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ProcessResponseBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	_ = tx.Close()

	got := bodyProcessedEvents(sink)
	if len(got) != 1 {
		t.Fatalf("want 1 body_processed event, got %d", len(got))
	}
	if got[0].Phase != types.PhaseResponseBody || got[0].BodyProcessor != "json" || got[0].BodyProcessorErr != nil {
		t.Errorf("got phase=%s processor=%q err=%v", got[0].Phase, got[0].BodyProcessor, got[0].BodyProcessorErr)
	}
}

// TestTelemetrySink_BodyProcessed_ResponseUnknownProcessor: an unknown
// response body processor is reported like an unknown request one.
func TestTelemetrySink_BodyProcessed_ResponseUnknownProcessor(t *testing.T) {
	sink := &recordingSink{}
	cfg := coraza.NewWAFConfig().WithDirectives(`
		SecRuleEngine On
		SecResponseBodyAccess On
		SecResponseBodyMimeType text/plain
		SecRule RESPONSE_STATUS "@streq 200" "id:20,phase:3,pass,nolog,ctl:responseBodyProcessor=nosuchproc"
	`)
	cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.ProcessRequestHeaders()
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.AddResponseHeader("Content-Type", "text/plain")
	tx.ProcessResponseHeaders(200, "HTTP/1.1")
	if _, _, err := tx.WriteResponseBody([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_, _ = tx.ProcessResponseBody()
	tx.ProcessLogging()
	_ = tx.Close()

	got := bodyProcessedEvents(sink)
	if len(got) != 1 {
		t.Fatalf("want 1 body_processed event, got %d", len(got))
	}
	if got[0].Phase != types.PhaseResponseBody || got[0].BodyProcessor != "nosuchproc" || got[0].BodyProcessorErr == nil {
		t.Errorf("got phase=%s processor=%q err=%v", got[0].Phase, got[0].BodyProcessor, got[0].BodyProcessorErr)
	}
}
