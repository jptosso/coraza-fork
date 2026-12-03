// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package corazawaf

import (
	"runtime/debug"
	"strings"
	"testing"
)

// TestTelemetryTXVariablesPanicKeepsSinkFrame: Close does not recover and
// re-raise a panic from the sink, so the stack still shows where it started.
// Not built for TinyGo, whose runtime/debug.Stack returns no frames.
func TestTelemetryTXVariablesPanicKeepsSinkFrame(t *testing.T) {
	waf := NewWAF()
	waf.SetTelemetrySink(&panickingTXSink{})
	tx := waf.NewTransaction()

	var stack string
	func() {
		defer func() {
			_ = recover()
			stack = string(debug.Stack())
		}()
		_ = tx.Close()
	}()

	if !strings.Contains(stack, "(*panickingTXSink).OnTXVariables") {
		t.Errorf("the panic lost the sink's frame:\n%s", stack)
	}
}
