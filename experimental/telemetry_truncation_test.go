// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package experimental_test

import (
	"context"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

func newTruncationWAF(t *testing.T, directives string, sink plugintypes.TelemetrySink) coraza.WAF {
	t.Helper()
	cfg := coraza.NewWAFConfig().WithDirectives(directives)
	cfg = experimental.WAFConfigWithTelemetrySink(cfg, sink)
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		t.Fatalf("new waf: %v", err)
	}
	return waf
}

// engineEventsOfKind returns the recorded engine events of the given kind.
func engineEventsOfKind(s *recordingSink, kind plugintypes.EngineEventKind) []plugintypes.EngineEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []plugintypes.EngineEvent
	for _, e := range s.errors {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// TestTelemetrySink_InputTruncated: every place the engine drops input before
// the rules see it emits exactly one input_truncated event for its stage, and
// carries the transaction id and context.
func TestTelemetrySink_InputTruncated(t *testing.T) {
	tests := []struct {
		name       string
		directives string
		run        func(tx types.Transaction)
		want       plugintypes.InputStage
	}{
		{
			name: "query string over SecArgumentsLimit",
			directives: `
				SecRuleEngine On
				SecArgumentsLimit 2
			`,
			run: func(tx types.Transaction) {
				tx.ProcessURI("/?a=1&b=2&c=3&d=4&e=5", "GET", "HTTP/1.1")
				tx.ProcessRequestHeaders()
			},
			want: plugintypes.InputStageArgsGet,
		},
		{
			name: "connector-added GET arguments over SecArgumentsLimit",
			directives: `
				SecRuleEngine On
				SecArgumentsLimit 2
			`,
			run: func(tx types.Transaction) {
				for _, k := range []string{"a", "b", "c", "d"} {
					tx.AddGetRequestArgument(k, "1")
				}
			},
			want: plugintypes.InputStageArgsGet,
		},
		{
			name: "connector-added POST arguments over SecArgumentsLimit",
			directives: `
				SecRuleEngine On
				SecArgumentsLimit 2
			`,
			run: func(tx types.Transaction) {
				for _, k := range []string{"a", "b", "c"} {
					tx.AddPostRequestArgument(k, "1")
				}
			},
			want: plugintypes.InputStageArgsPost,
		},
		{
			name: "URLENCODED body processor over SecArgumentsLimit",
			directives: `
				SecRuleEngine On
				SecRequestBodyAccess On
				SecArgumentsLimit 2
			`,
			run: func(tx types.Transaction) {
				tx.ProcessURI("/", "POST", "HTTP/1.1")
				tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
				tx.ProcessRequestHeaders()
				if _, _, err := tx.WriteRequestBody([]byte("a=1&b=2&c=3&d=4")); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.ProcessRequestBody(); err != nil {
					t.Fatal(err)
				}
			},
			want: plugintypes.InputStageArgsPost,
		},
		{
			name: "path arguments over SecArgumentsLimit",
			directives: `
				SecRuleEngine On
				SecArgumentsLimit 1
			`,
			run: func(tx types.Transaction) {
				tx.AddPathRequestArgument("a", "1")
				tx.AddPathRequestArgument("b", "2")
			},
			want: plugintypes.InputStageArgsPath,
		},
		{
			name: "response arguments over SecArgumentsLimit",
			directives: `
				SecRuleEngine On
				SecArgumentsLimit 1
			`,
			run: func(tx types.Transaction) {
				tx.AddResponseArgument("a", "1")
				tx.AddResponseArgument("b", "2")
			},
			want: plugintypes.InputStageArgsResponse,
		},
		{
			name: "request body over SecRequestBodyLimit with ProcessPartial",
			directives: `
				SecRuleEngine On
				SecRequestBodyAccess On
				SecRequestBodyLimit 16
				SecRequestBodyLimitAction ProcessPartial
			`,
			run: func(tx types.Transaction) {
				tx.ProcessURI("/", "POST", "HTTP/1.1")
				tx.AddRequestHeader("Content-Type", "text/plain")
				tx.ProcessRequestHeaders()
				// Three writes past the limit: still one event.
				for i := 0; i < 3; i++ {
					if _, _, err := tx.WriteRequestBody([]byte("a=veryLongValueBeyondTheLimit")); err != nil {
						t.Fatal(err)
					}
				}
			},
			want: plugintypes.InputStageRequestBody,
		},
		{
			name: "request body read from a reader with ProcessPartial",
			directives: `
				SecRuleEngine On
				SecRequestBodyAccess On
				SecRequestBodyLimit 16
				SecRequestBodyLimitAction ProcessPartial
			`,
			run: func(tx types.Transaction) {
				tx.ProcessURI("/", "POST", "HTTP/1.1")
				tx.ProcessRequestHeaders()
				if _, _, err := tx.ReadRequestBodyFrom(strings.NewReader("a=veryLongValueBeyondTheLimit")); err != nil {
					t.Fatal(err)
				}
			},
			want: plugintypes.InputStageRequestBody,
		},
		{
			name: "response body over SecResponseBodyLimit with ProcessPartial",
			directives: `
				SecRuleEngine On
				SecResponseBodyAccess On
				SecResponseBodyMimeType text/plain
				SecResponseBodyLimit 16
				SecResponseBodyLimitAction ProcessPartial
			`,
			run: func(tx types.Transaction) {
				tx.ProcessURI("/", "GET", "HTTP/1.1")
				tx.ProcessRequestHeaders()
				if _, err := tx.ProcessRequestBody(); err != nil {
					t.Fatal(err)
				}
				tx.AddResponseHeader("Content-Type", "text/plain")
				tx.ProcessResponseHeaders(200, "HTTP/1.1")
				if _, _, err := tx.WriteResponseBody([]byte("a response body longer than sixteen bytes")); err != nil {
					t.Fatal(err)
				}
			},
			want: plugintypes.InputStageResponseBody,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			waf := newTruncationWAF(t, tc.directives, sink)
			tx := waf.NewTransactionWithID("trunc-1")
			tc.run(tx)
			tx.ProcessLogging()
			_ = tx.Close()

			got := engineEventsOfKind(sink, plugintypes.EngineEventInputTruncated)
			if len(got) != 1 {
				t.Fatalf("want 1 input_truncated event, got %d: %+v", len(got), sink.errors)
			}
			if got[0].Stage != tc.want {
				t.Errorf("stage = %s, want %s", got[0].Stage, tc.want)
			}
			if got[0].TransactionID != "trunc-1" {
				t.Errorf("transaction id = %q", got[0].TransactionID)
			}
			if got[0].Context == nil {
				t.Error("context must be set on a transaction-scoped engine event")
			}
			if n := len(engineEventsOfKind(sink, plugintypes.EngineEventBodyLimitRejected)); n != 0 {
				t.Errorf("ProcessPartial/argument drops must not report body_limit_rejected, got %d", n)
			}
		})
	}
}

// TestTelemetrySink_InputNotTruncated: input under every limit emits nothing.
func TestTelemetrySink_InputNotTruncated(t *testing.T) {
	sink := &recordingSink{}
	waf := newTruncationWAF(t, `
		SecRuleEngine On
		SecRequestBodyAccess On
		SecRequestBodyLimit 1024
		SecRequestBodyLimitAction ProcessPartial
		SecArgumentsLimit 10
	`, sink)
	tx := waf.NewTransaction()
	tx.ProcessURI("/?a=1&b=2", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody([]byte("c=3&d=4")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	_ = tx.Close()

	if len(sink.errors) != 0 {
		t.Fatalf("want no engine events, got %+v", sink.errors)
	}
}

// TestTelemetrySink_InputTruncated_StagesAreIndependent: each stage reports
// once, so a request truncated at two stages produces two events.
func TestTelemetrySink_InputTruncated_StagesAreIndependent(t *testing.T) {
	sink := &recordingSink{}
	waf := newTruncationWAF(t, `
		SecRuleEngine On
		SecArgumentsLimit 1
	`, sink)
	tx := waf.NewTransaction()
	for i := 0; i < 3; i++ {
		tx.AddGetRequestArgument("g", "1")
		tx.AddPathRequestArgument("p", "1")
	}
	tx.ProcessLogging()
	_ = tx.Close()

	got := engineEventsOfKind(sink, plugintypes.EngineEventInputTruncated)
	if len(got) != 2 {
		t.Fatalf("want 2 events (args_get, args_path), got %+v", got)
	}
	if got[0].Stage != plugintypes.InputStageArgsGet || got[1].Stage != plugintypes.InputStageArgsPath {
		t.Errorf("stages = %s, %s", got[0].Stage, got[1].Stage)
	}

	// The per-stage memory is per transaction: a pooled transaction reports again.
	tx = waf.NewTransaction()
	tx.AddGetRequestArgument("g", "1")
	tx.AddGetRequestArgument("g", "1")
	_ = tx.Close()
	if n := len(engineEventsOfKind(sink, plugintypes.EngineEventInputTruncated)); n != 3 {
		t.Fatalf("second transaction must report its own truncation, total events = %d", n)
	}
}

// TestTelemetrySink_InputTruncated_GetThenBodyProcessor: the URLENCODED
// processor's own truncation is reported even when GET arguments already set
// ARGUMENTS_LIMIT_REACHED, and the variable rules see is unchanged.
func TestTelemetrySink_InputTruncated_GetThenBodyProcessor(t *testing.T) {
	sink := &recordingSink{}
	waf := newTruncationWAF(t, `
		SecRuleEngine On
		SecRequestBodyAccess On
		SecArgumentsLimit 2
		SecRule ARGS_POST:p "@streq 1" "id:400,phase:2,pass,log,chain"
			SecRule ARGUMENTS_LIMIT_REACHED "@streq 1" ""
	`, sink)
	tx := waf.NewTransaction()
	tx.ProcessURI("/?a=1&b=2&c=3", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "application/x-www-form-urlencoded")
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody([]byte("p=1&q=2&r=3")); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		t.Fatal(err)
	}
	tx.ProcessLogging()
	_ = tx.Close()

	got := engineEventsOfKind(sink, plugintypes.EngineEventInputTruncated)
	if len(got) != 2 || got[0].Stage != plugintypes.InputStageArgsGet || got[1].Stage != plugintypes.InputStageArgsPost {
		t.Fatalf("want args_get then args_post, got %+v", got)
	}
	if len(sink.matches) != 1 || sink.matches[0].Rule.ID() != 400 {
		t.Fatalf("rule 400 must still see ARGUMENTS_LIMIT_REACHED=1, matches=%d", len(sink.matches))
	}
}

// TestTelemetrySink_BodyLimitRejected: the Reject limit action reports
// body_limit_rejected with its stage, and no truncation.
func TestTelemetrySink_BodyLimitRejected(t *testing.T) {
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
	it, _, err := tx.WriteRequestBody([]byte("a=veryLongValueBeyondTheLimit"))
	if err != nil {
		t.Fatal(err)
	}
	if it == nil || it.Status != 413 {
		t.Fatalf("want a 413 interruption, got %+v", it)
	}
	tx.ProcessLogging()
	_ = tx.Close()

	got := engineEventsOfKind(sink, plugintypes.EngineEventBodyLimitRejected)
	if len(got) != 1 {
		t.Fatalf("want 1 body_limit_rejected event, got %+v", sink.errors)
	}
	if got[0].Stage != plugintypes.InputStageRequestBody {
		t.Errorf("stage = %s, want request_body", got[0].Stage)
	}
	if n := len(engineEventsOfKind(sink, plugintypes.EngineEventInputTruncated)); n != 0 {
		t.Errorf("a rejected body is not a truncated one, got %d input_truncated", n)
	}
}

func TestInputStage_Strings(t *testing.T) {
	cases := map[plugintypes.InputStage]string{
		plugintypes.InputStageArgsGet:      "args_get",
		plugintypes.InputStageArgsPost:     "args_post",
		plugintypes.InputStageArgsPath:     "args_path",
		plugintypes.InputStageArgsResponse: "args_response",
		plugintypes.InputStageRequestBody:  "request_body",
		plugintypes.InputStageResponseBody: "response_body",
		plugintypes.InputStage(0):          "unknown",
	}
	for s, want := range cases {
		if got := s.String(); got != want {
			t.Errorf("InputStage(%d).String() = %q, want %q", s, got, want)
		}
	}
	//nolint:staticcheck // SA1019: the deprecated alias is what this checks.
	if plugintypes.EngineEventBodyTruncated != plugintypes.EngineEventBodyLimitRejected {
		t.Error("deprecated EngineEventBodyTruncated must alias EngineEventBodyLimitRejected")
	}
}

// truncatedStages lists the stages of the recorded input_truncated events, in order.
func truncatedStages(s *recordingSink) string {
	var out []string
	for _, e := range engineEventsOfKind(s, plugintypes.EngineEventInputTruncated) {
		out = append(out, e.Stage.String())
	}
	return strings.Join(out, ",")
}

func ruleMatched(s *recordingSink, id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.matches {
		if m.Rule.ID() == id {
			return true
		}
	}
	return false
}

// TestTelemetrySink_InputTruncated_EarlierStageOnly: when GET arguments set
// ARGUMENTS_LIMIT_REACHED and the body processor drops nothing, only args_get
// is reported, and the rules of the body phase still read 1. The first
// assertion fails if ARGUMENTS_LIMIT_REACHED is not held at "0" for the
// processor call; the second fails if it is not restored afterwards.
func TestTelemetrySink_InputTruncated_EarlierStageOnly(t *testing.T) {
	for _, tc := range []struct{ name, contentType, body, rule string }{
		{name: "urlencoded", contentType: "application/x-www-form-urlencoded", body: "p=1"},
		{
			name:        "json",
			contentType: "application/json",
			body:        `{"p":1}`,
			rule:        `SecRule REQUEST_URI "@rx ." "id:9,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			waf := newTruncationWAF(t, `
				SecRuleEngine On
				SecRequestBodyAccess On
				SecArgumentsLimit 2
				`+tc.rule+`
				SecRule ARGUMENTS_LIMIT_REACHED "@streq 1" "id:400,phase:2,pass,log"
				SecRule ARGUMENTS_LIMIT_REACHED "!@streq 1" "id:401,phase:2,pass,log"
			`, sink)
			tx := waf.NewTransaction()
			tx.ProcessURI("/?a=1&b=2&c=3", "POST", "HTTP/1.1")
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

			if got := truncatedStages(sink); got != "args_get" {
				t.Errorf("stages = %q, want args_get only", got)
			}
			if !ruleMatched(sink, 400) || ruleMatched(sink, 401) {
				t.Errorf("phase 2 rules must read ARGUMENTS_LIMIT_REACHED=1: rule 400 matched=%v, rule 401 matched=%v",
					ruleMatched(sink, 400), ruleMatched(sink, 401))
			}
		})
	}
}

// TestTelemetrySink_InputTruncated_ResponseProcessor: a response body
// processor reports args_response only for its own drops, also after the
// query string was truncated, and phase 4 rules still read 1.
func TestTelemetrySink_InputTruncated_ResponseProcessor(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{body: `{"p":1}`, want: "args_get"},
		{body: `{"p":1,"q":2,"r":3}`, want: "args_get,args_response"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			sink := &recordingSink{}
			waf := newTruncationWAF(t, `
				SecRuleEngine On
				SecResponseBodyAccess On
				SecResponseBodyMimeType application/json
				SecArgumentsLimit 2
				SecRule REQUEST_URI "@rx ." "id:9,phase:1,pass,nolog,ctl:responseBodyProcessor=JSON"
				SecRule ARGUMENTS_LIMIT_REACHED "@streq 1" "id:400,phase:4,pass,log"
			`, sink)
			tx := waf.NewTransaction()
			tx.ProcessURI("/?a=1&b=2&c=3", "GET", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			tx.AddResponseHeader("Content-Type", "application/json")
			tx.ProcessResponseHeaders(200, "HTTP/1.1")
			if _, _, err := tx.WriteResponseBody([]byte(tc.body)); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ProcessResponseBody(); err != nil {
				t.Fatal(err)
			}
			tx.ProcessLogging()
			_ = tx.Close()

			if got := truncatedStages(sink); got != tc.want {
				t.Errorf("stages = %q, want %q", got, tc.want)
			}
			if !ruleMatched(sink, 400) {
				t.Error("phase 4 rule must read ARGUMENTS_LIMIT_REACHED=1")
			}
		})
	}
}

// plainReader hides the Len method of strings.Reader, so the body is read
// through the branch that checks the limit after copying.
type plainReader struct{ r *strings.Reader }

func (p plainReader) Read(b []byte) (int, error) { return p.r.Read(b) }

// TestTelemetrySink_InputTruncated_PlainReader: request and response bodies
// read from a reader without Len() report their stage too.
func TestTelemetrySink_InputTruncated_PlainReader(t *testing.T) {
	body := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name    string
		request bool
		want    string
	}{
		{name: "request", request: true, want: "request_body"},
		{name: "response", request: false, want: "response_body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &recordingSink{}
			waf := newTruncationWAF(t, `
				SecRuleEngine On
				SecRequestBodyAccess On
				SecResponseBodyAccess On
				SecResponseBodyMimeType text/plain
				SecRequestBodyLimit 16
				SecRequestBodyLimitAction ProcessPartial
				SecResponseBodyLimit 16
				SecResponseBodyLimitAction ProcessPartial
			`, sink)
			tx := waf.NewTransaction()
			tx.ProcessURI("/", "POST", "HTTP/1.1")
			tx.ProcessRequestHeaders()
			if tc.request {
				if _, _, err := tx.ReadRequestBodyFrom(plainReader{strings.NewReader(body)}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ProcessRequestBody(); err != nil {
				t.Fatal(err)
			}
			tx.AddResponseHeader("Content-Type", "text/plain")
			tx.ProcessResponseHeaders(200, "HTTP/1.1")
			if !tc.request {
				if _, _, err := tx.ReadResponseBodyFrom(plainReader{strings.NewReader(body)}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.ProcessResponseBody(); err != nil {
				t.Fatal(err)
			}
			tx.ProcessLogging()
			_ = tx.Close()

			if got := truncatedStages(sink); got != tc.want {
				t.Errorf("stages = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestTelemetrySink_EngineErrorCarriesContext: an engine error raised inside
// a transaction carries the transaction's context.
func TestTelemetrySink_EngineErrorCarriesContext(t *testing.T) {
	sink := &recordingSink{}
	waf := newTruncationWAF(t, `
		SecRuleEngine On
		SecRequestBodyAccess On
		SecRule REQUEST_URI "@rx ." "id:9,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
	`, sink)
	type ctxKey struct{}
	ctx := context.WithValue(context.Background(), ctxKey{}, "v")
	tx := waf.(experimental.WAFWithOptions).NewTransactionWithOptions(experimental.Options{Context: ctx})
	tx.ProcessURI("/", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Content-Type", "application/json")
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody([]byte(`{"p":`)); err != nil {
		t.Fatal(err)
	}
	_, _ = tx.ProcessRequestBody()
	tx.ProcessLogging()
	_ = tx.Close()

	got := engineEventsOfKind(sink, plugintypes.EngineEventBodyProcessor)
	if len(got) != 1 {
		t.Fatalf("want 1 body_processor engine event, got %+v", sink.errors)
	}
	if got[0].Context != ctx {
		t.Error("the engine event must carry the transaction's context")
	}
}
