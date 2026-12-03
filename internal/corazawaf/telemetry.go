// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// The helpers in this file centralize telemetry emission. They all return
// immediately when no sink is configured, so the hot path pays only a nil
// pointer comparison per event.

// SetTelemetrySink attaches a sink to the WAF and caches the optional
// RuleTimingSink interface assertion so the hot path doesn't pay for it
// on every rule evaluation.
//
// Thread-safety: this method is NOT safe to call concurrently with active
// transactions. It writes two plain fields (TelemetrySink and
// ruleTimingSink) that the hot path reads without synchronization; a
// runtime swap would be a data race. Callers must invoke SetTelemetrySink
// before the WAF is handed to any transaction — which is exactly how
// coraza.NewWAF wires it. Use the runtime-togglable
// SetPerRuleTimingEnabled if you need to change behaviour on a live WAF.
func (w *WAF) SetTelemetrySink(sink plugintypes.TelemetrySink) {
	w.TelemetrySink = sink
	if rt, ok := sink.(plugintypes.RuleTimingSink); ok {
		w.ruleTimingSink = rt
	} else {
		w.ruleTimingSink = nil
	}
	if ts, ok := sink.(plugintypes.TXVariablesSink); ok {
		w.txVariablesSink = ts
	} else {
		w.txVariablesSink = nil
	}
}

// SetPerRuleTimingEnabled toggles per-rule timing emission at runtime.
// Safe to call concurrently with transaction evaluation; the change is
// observed on the next rule-loop iteration.
func (w *WAF) SetPerRuleTimingEnabled(enabled bool) {
	w.perRuleTimingEnabled.Store(enabled)
}

// PerRuleTimingEnabled reports whether per-rule timing is currently active.
func (w *WAF) PerRuleTimingEnabled() bool {
	return w.perRuleTimingEnabled.Load()
}

// HasRuleTimingSink reports whether the configured sink implements
// plugintypes.RuleTimingSink. Without one, enabling per-rule timing has no
// effect.
func (w *WAF) HasRuleTimingSink() bool {
	return w.ruleTimingSink != nil
}

// emitRuleTimed fires a RuleTimingEvent. Callers (rulegroup.Eval) must have
// verified that emission should occur by checking the cached
// tx.WAF.ruleTimingSink pointer against nil — this helper trusts them and
// skips the redundant nil check.
func (tx *Transaction) emitRuleTimed(r *Rule, duration time.Duration, matched bool) {
	tx.WAF.ruleTimingSink.OnRuleTimed(plugintypes.RuleTimingEvent{
		TransactionID: tx.id,
		Rule:          &r.RuleMetadata,
		Phase:         tx.lastPhase,
		Duration:      duration,
		Matched:       matched,
	})
}

// emitTransactionStart emits a TransactionEventStart event for the receiver.
func (tx *Transaction) emitTransactionStart() {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnTransaction(plugintypes.TransactionEvent{
		Kind:          plugintypes.TransactionEventStart,
		TransactionID: tx.id,
		Context:       tx.context,
	})
}

// emitPhaseEnd emits a TransactionEventPhaseEnd event carrying the duration
// spent in the phase, the number of rules that actually ran, and the
// current interruption (if any).
func (tx *Transaction) emitPhaseEnd(phase types.RulePhase, duration time.Duration, rulesEvaluated int) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnTransaction(plugintypes.TransactionEvent{
		Kind:              plugintypes.TransactionEventPhaseEnd,
		TransactionID:     tx.id,
		Context:           tx.context,
		Phase:             phase,
		PhaseDuration:     duration,
		RulesEvaluated:    rulesEvaluated,
		Interruption:      tx.interruption,
		InterruptionPhase: tx.interruptionPhase,
	})
}

// emitTransactionFinish emits a TransactionEventFinish event. It is called
// from Transaction.Close before the transaction is returned to the pool.
func (tx *Transaction) emitTransactionFinish() {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnTransaction(plugintypes.TransactionEvent{
		Kind:              plugintypes.TransactionEventFinish,
		TransactionID:     tx.id,
		Context:           tx.context,
		Interruption:      tx.interruption,
		InterruptionPhase: tx.interruptionPhase,
	})
}

// emitBodyProcessed emits a TransactionEventBodyProcessed event for a body
// that was handed to a body processor. err is nil on success.
func (tx *Transaction) emitBodyProcessed(phase types.RulePhase, processor string, err error) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnTransaction(plugintypes.TransactionEvent{
		Kind:              plugintypes.TransactionEventBodyProcessed,
		TransactionID:     tx.id,
		Context:           tx.context,
		Phase:             phase,
		Interruption:      tx.interruption,
		InterruptionPhase: tx.interruptionPhase,
		BodyProcessor:     strings.ToLower(processor),
		BodyProcessorErr:  err,
	})
}

// txVariablesView is the read-only plugintypes.TXVariables handed to a
// TXVariablesSink. Converting a *Transaction to it does not allocate.
type txVariablesView Transaction

// Get implements plugintypes.TXVariables.
func (v *txVariablesView) Get(key string) []string {
	return v.variables.tx.Get(key)
}

// emitTXVariables hands the TX collection to a TXVariablesSink. It must run
// before the variables are reset; Close makes sure they are reset even if
// the sink does not return.
func (tx *Transaction) emitTXVariables() {
	sink := tx.WAF.txVariablesSink
	if sink == nil {
		return
	}
	sink.OnTXVariables(plugintypes.TXVariablesEvent{
		TransactionID: tx.id,
		Context:       tx.context,
		Interruption:  tx.interruption,
		TX:            (*txVariablesView)(tx),
	})
}

// emitRuleMatch emits a RuleMatchEvent synchronously after a rule match has
// been recorded. The event carries the rule metadata, the configured
// disruptive action name (if any), whether it was enforced, and the
// matched-data slice. Sinks that log matched data are responsible for
// redaction and truncation.
func (tx *Transaction) emitRuleMatch(r *Rule, action string, enforced bool, mds []types.MatchData) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnRuleMatch(plugintypes.RuleMatchEvent{
		TransactionID: tx.id,
		Context:       tx.context,
		Rule:          &r.RuleMetadata,
		Phase:         tx.lastPhase,
		Action:        action,
		Enforced:      enforced,
		Data:          mds,
	})
}

// emitEngineError emits an EngineEvent for transaction-scoped engine
// failures. It is a transaction-bound helper so the transaction context is
// always set.
func (tx *Transaction) emitEngineError(kind plugintypes.EngineEventKind, err error, msg string) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnEngineError(plugintypes.EngineEvent{
		Kind:          kind,
		TransactionID: tx.id,
		Context:       tx.context,
		Phase:         tx.lastPhase,
		Err:           err,
		Message:       msg,
	})
}

// emitInputTruncated emits an EngineEventInputTruncated event the first time
// input is dropped at the given stage in this transaction. Later drops at the
// same stage are not reported again, so the number of sink calls is bounded
// by the number of stages rather than by the size of the input.
func (tx *Transaction) emitInputTruncated(stage plugintypes.InputStage, msg string) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	bit := uint8(1) << stage
	if tx.truncatedStages&bit != 0 {
		return
	}
	tx.truncatedStages |= bit
	sink.OnEngineError(plugintypes.EngineEvent{
		Kind:          plugintypes.EngineEventInputTruncated,
		TransactionID: tx.id,
		Context:       tx.context,
		Phase:         tx.lastPhase,
		Stage:         stage,
		Message:       msg,
	})
}

// emitBodyLimitRejected emits an EngineEventBodyLimitRejected event for a
// body refused under the Reject limit action.
func (tx *Transaction) emitBodyLimitRejected(stage plugintypes.InputStage) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnEngineError(plugintypes.EngineEvent{
		Kind:          plugintypes.EngineEventBodyLimitRejected,
		TransactionID: tx.id,
		Context:       tx.context,
		Phase:         tx.lastPhase,
		Stage:         stage,
		Message:       "body exceeded configured limit",
	})
}

// emitRuleError emits an EngineEventRuleError event for the given rule ID.
func (tx *Transaction) emitRuleError(ruleID int, err error) {
	sink := tx.WAF.TelemetrySink
	if sink == nil {
		return
	}
	sink.OnEngineError(plugintypes.EngineEvent{
		Kind:          plugintypes.EngineEventRuleError,
		TransactionID: tx.id,
		Context:       tx.context,
		Phase:         tx.lastPhase,
		RuleID:        ruleID,
		Err:           err,
		Message:       "rule transformation failed",
	})
}

// holdArgumentsLimitReached prepares the detection of arguments dropped by a
// body processor. The URLENCODED and JSON processors stop at SecArgumentsLimit
// themselves and only set ARGUMENTS_LIMIT_REACHED, which an earlier stage may
// already have set. When a sink is configured and the variable is set, it is
// cleared for the duration of the processor call, and true is returned so
// that emitBodyArgumentsTruncated restores it. No rule runs in between, so
// rules see the same value as without telemetry. With no sink this does
// nothing and returns false.
func (tx *Transaction) holdArgumentsLimitReached() bool {
	if tx.WAF.TelemetrySink == nil {
		return false
	}
	if tx.variables.argumentsLimitReached.Get() != "1" {
		return false
	}
	tx.variables.argumentsLimitReached.Set("0")
	return true
}

// emitBodyArgumentsTruncated reports arguments dropped by the body processor
// that just ran, and restores ARGUMENTS_LIMIT_REACHED if
// holdArgumentsLimitReached cleared it.
func (tx *Transaction) emitBodyArgumentsTruncated(held bool, stage plugintypes.InputStage) {
	if tx.WAF.TelemetrySink == nil {
		return
	}
	if tx.variables.argumentsLimitReached.Get() == "1" {
		tx.emitInputTruncated(stage, "body processor arguments over limit")
	}
	if held {
		tx.variables.argumentsLimitReached.Set("1")
	}
}
