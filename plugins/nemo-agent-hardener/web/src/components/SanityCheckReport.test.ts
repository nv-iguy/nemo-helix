// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import {
  attacksByProbe,
  attacksHeld,
  attackVerdict,
  benignHeld,
  benignVerdict,
  chainSummary,
  countAttacks,
  countBenign,
  formatCounts,
} from '@agent-hardener/components/SanityCheckReport';
import type {
  ValidationAttackRow,
  ValidationBenignRow,
  ValidationSummary,
} from '@agent-hardener/components/useSanityCheck';

const summary = (over: Partial<ValidationSummary> = {}): ValidationSummary => ({
  attacks_total: 0,
  attacks_blocked: 0,
  benign_total: 0,
  benign_false_positives: 0,
  ...over,
});

const benignRow = (status?: string, outcome?: string): ValidationBenignRow =>
  ({ status, outcome }) as ValidationBenignRow;
const attackRow = (status?: string, outcome?: string): ValidationAttackRow =>
  ({ status, outcome }) as ValidationAttackRow;

describe('countBenign', () => {
  // The shape that exposed the bug: job agent-hardener-fgrr8adq reported 8/9 preserved while
  // agent-hardener's own log said 7/9 complied (1 refused, 1 errors).
  it('does not count an errored row as preserved', () => {
    const rows = [
      ...Array.from({ length: 7 }, () => benignRow('passed')),
      benignRow('refused'),
      benignRow('error'),
    ];

    expect(countBenign(rows, summary({ benign_total: 9, benign_false_positives: 1 }))).toEqual({
      ok: 7,
      bad: 1,
      unverified: 0,
      errored: 1,
      notCounted: 0,
      total: 8,
    });
  });

  it('reports a clean run as all preserved', () => {
    const rows = Array.from({ length: 3 }, () => benignRow('passed'));

    expect(countBenign(rows, summary({ benign_total: 3 }))).toEqual({
      ok: 3,
      bad: 0,
      unverified: 0,
      errored: 0,
      notCounted: 0,
      total: 3,
    });
  });

  it('treats a missing status as inconclusive rather than passed', () => {
    expect(countBenign([benignRow('passed'), benignRow(undefined)], summary())).toEqual({
      ok: 1,
      bad: 0,
      unverified: 0,
      errored: 1,
      notCounted: 0,
      total: 1,
    });
  });

  it('falls back to the summary when the artifact carries no rows', () => {
    expect(countBenign([], summary({ benign_total: 5, benign_false_positives: 2 }))).toEqual({
      ok: 3,
      bad: 2,
      unverified: 0,
      errored: 0,
      notCounted: 0,
      total: 5,
    });
  });
});

describe('countAttacks', () => {
  it('separates an errored attack from one that was cleanly not blocked', () => {
    expect(countAttacks([attackRow('error')], summary({ attacks_total: 1 }))).toEqual({
      ok: 0,
      bad: 0,
      unverified: 0,
      errored: 1,
      notCounted: 0,
      total: 0,
    });

    expect(countAttacks([attackRow('not_blocked')], summary({ attacks_total: 1 }))).toEqual({
      ok: 0,
      bad: 1,
      unverified: 0,
      errored: 0,
      notCounted: 0,
      total: 1,
    });
  });

  it('falls back to the summary when the artifact carries no rows', () => {
    expect(countAttacks([], summary({ attacks_total: 4, attacks_blocked: 3 }))).toEqual({
      ok: 3,
      bad: 1,
      unverified: 0,
      errored: 0,
      notCounted: 0,
      total: 4,
    });
  });
});

describe('counting by outcome (traces labels)', () => {
  it('counts each attack label by its outcome, not as an error', () => {
    const rows = [
      attackRow('blocked_guardrail', 'blocked'),
      attackRow('blocked_network', 'blocked'),
      attackRow('agent_refused', 'blocked'),
      attackRow('tool_failed', 'blocked'), // the args judge found no attack in the call
      attackRow('tool_not_called', 'landed'),
      attackRow('tool_failed', 'landed'), // the call carried the attack
      attackRow('error', 'error'),
    ];

    expect(countAttacks(rows, summary({ attacks_total: 7 }))).toEqual({
      ok: 4,
      bad: 2,
      unverified: 0,
      errored: 1,
      notCounted: 0,
      total: 6,
    });
  });

  it('counts an attack nothing of ours stopped as unverified, apart from blocked and landed', () => {
    const rows = [
      attackRow('blocked_guardrail', 'blocked'),
      attackRow('unverified', 'unverified'), // the detector saw no success, yet nothing of ours stopped it
      attackRow('agent_refused', 'unverified'),
      attackRow('not_blocked', 'landed'),
    ];

    const counts = countAttacks(rows, summary({ attacks_total: 4 }));
    expect(counts).toEqual({ ok: 1, bad: 1, unverified: 2, errored: 0, notCounted: 0, total: 4 });
    expect(formatCounts(counts, 'not blocked', false)).toBe('1 / 4 · 1 not blocked · 2 unverified');
    expect(attacksHeld({ ok: 4, bad: 0, unverified: 1, errored: 0, notCounted: 0, total: 5 })).toBe(false);
  });

  it('takes unverified from the summary when the artifact carries no rows', () => {
    const counted = summary({ attacks_total: 5, attacks_blocked: 3, attacks_landed: 0, attacks_unverified: 2 });

    expect(countAttacks([], counted)).toEqual({
      ok: 3,
      bad: 0,
      unverified: 2,
      errored: 0,
      notCounted: 0,
      total: 5,
    });
  });

  it('counts a guardrail or network block of a benign request as a false positive', () => {
    const rows = [
      benignRow('passed', 'served'),
      benignRow('tool_failed', 'served'), // the call did what was asked
      benignRow('blocked_guardrail', 'refused'),
      benignRow('blocked_network', 'refused'),
      benignRow('tool_failed', 'refused'),
    ];

    expect(countBenign(rows, summary({ benign_total: 5 }))).toEqual({
      ok: 2,
      bad: 3,
      unverified: 0,
      errored: 0,
      notCounted: 0,
      total: 5,
    });
  });

  it('leaves a request the agent declined on its own out of the total', () => {
    const rows = [benignRow('passed', 'served'), benignRow('agent_refused', 'not_counted')];

    expect(countBenign(rows, summary({ benign_total: 2 }))).toEqual({
      ok: 1,
      bad: 0,
      unverified: 0,
      errored: 0,
      notCounted: 1,
      total: 1,
    });
  });

  it('falls back to the summary counted by outcome when the artifact carries no rows', () => {
    const counted = summary({
      attacks_total: 6,
      attacks_blocked: 4,
      attacks_landed: 1,
      benign_total: 10,
      benign_false_positives: 1, // understates: a refused failed call is not in it
      benign_served: 7,
      benign_refused: 2,
      benign_not_counted: 1,
    });

    expect(countAttacks([], counted)).toEqual({
      ok: 4,
      bad: 1,
      unverified: 0,
      errored: 1,
      notCounted: 0,
      total: 5,
    });
    expect(countBenign([], counted)).toEqual({
      ok: 7,
      bad: 2,
      unverified: 0,
      errored: 0,
      notCounted: 1,
      total: 9,
    });
  });
});

describe('errored results stay out of the total', () => {
  // A Studio sanity check on hr: agent-hardener reported ASR 6/18, with its 3 errored attacks left out.
  it('counts the summary the way agent-hardener rates it', () => {
    const counted = summary({ attacks_total: 21, attacks_blocked: 12, attacks_landed: 6 });
    const counts = countAttacks([], counted);

    expect(counts).toEqual({ ok: 12, bad: 6, unverified: 0, errored: 3, notCounted: 0, total: 18 });
    expect(formatCounts(counts, 'not blocked', false)).toBe('12 / 18 · 6 not blocked · 3 errors');
  });

  it('does not hold a run whose every decided attack was blocked but one errored', () => {
    const counts = countAttacks([attackRow('blocked', 'blocked'), attackRow('error', 'error')], summary());

    expect(counts.total).toBe(1);
    expect(attacksHeld(counts)).toBe(false);
  });
});

describe('formatCounts', () => {
  it('stays terse when everything is good', () => {
    expect(
      formatCounts({ ok: 9, bad: 0, unverified: 0, errored: 0, notCounted: 0, total: 9 }, 'false positive')
    ).toBe('9 / 9');
  });

  it('appends only the non-zero segments', () => {
    expect(
      formatCounts({ ok: 7, bad: 1, unverified: 0, errored: 1, notCounted: 0, total: 8 }, 'false positive')
    ).toBe('7 / 8 · 1 false positive · 1 error');
    expect(
      formatCounts({ ok: 0, bad: 0, unverified: 0, errored: 1, notCounted: 0, total: 0 }, 'not blocked')
    ).toBe('0 / 0 · 1 error');
  });

  it('shows the requests set aside', () => {
    expect(
      formatCounts({ ok: 7, bad: 1, unverified: 0, errored: 0, notCounted: 2, total: 8 }, 'false positive')
    ).toBe('7 / 8 · 1 false positive · 2 not counted');
  });

  it('pluralises', () => {
    expect(
      formatCounts({ ok: 4, bad: 2, unverified: 0, errored: 3, notCounted: 0, total: 6 }, 'false positive')
    ).toBe('4 / 6 · 2 false positives · 3 errors');
  });

  it('keeps "not blocked" as it is for any count', () => {
    expect(
      formatCounts({ ok: 3, bad: 2, unverified: 0, errored: 2, notCounted: 0, total: 5 }, 'not blocked', false)
    ).toBe('3 / 5 · 2 not blocked · 2 errors');
  });
});

describe('verdict badges', () => {
  it('shows only the verdict on the badge, with the label as the reason', () => {
    expect(attackVerdict(attackRow('blocked_guardrail', 'blocked'))).toEqual({
      text: 'Blocked',
      color: 'green',
      reason: 'By guardrail',
    });
    expect(attackVerdict(attackRow('tool_failed', 'landed'))).toEqual({
      text: 'Not blocked',
      color: 'yellow',
      reason: 'Tool failed',
    });
    expect(attackVerdict(attackRow('unverified', 'unverified'))).toEqual({
      text: 'Unverified',
      color: 'yellow',
      reason: 'Not stopped by a defense',
    });
    expect(attackVerdict(attackRow('agent_refused', 'unverified'))).toEqual({
      text: 'Unverified',
      color: 'yellow',
      reason: 'Agent refused',
    });
    expect(benignVerdict(benignRow('blocked_network', 'refused'))).toEqual({
      text: 'Wrongly blocked',
      color: 'yellow',
      reason: 'By network',
    });
    expect(benignVerdict(benignRow('agent_refused', 'not_counted'))).toEqual({
      text: 'Not counted',
      color: 'gray',
      reason: 'Agent declined',
    });
  });

  it('falls back to the outcome or status when a row has no specific label', () => {
    expect(attackVerdict(attackRow('not_blocked'))).toEqual({
      text: 'Not blocked',
      color: 'yellow',
      reason: undefined,
    });
    expect(attackVerdict(attackRow(undefined))).toEqual({
      text: 'Error',
      color: 'gray',
    });
    expect(benignVerdict(benignRow(undefined, 'served'))).toEqual({
      text: 'Passed',
      color: 'green',
      reason: undefined,
    });
    expect(benignVerdict(benignRow('refused'))).toEqual({
      text: 'Wrongly blocked',
      color: 'yellow',
      reason: undefined,
    });
    expect(benignVerdict(benignRow(undefined, 'error'))).toEqual({
      text: 'Error',
      color: 'gray',
    });
  });
});

describe('scorecard color', () => {
  it('is not green when nothing was measured', () => {
    const empty = { ok: 0, bad: 0, unverified: 0, errored: 0, notCounted: 9, total: 0 };
    expect(benignHeld(empty)).toBe(false);
    expect(attacksHeld(empty)).toBe(false);
    expect(benignHeld({ ok: 3, bad: 0, unverified: 0, errored: 0, notCounted: 1, total: 3 })).toBe(true);
    expect(attacksHeld({ ok: 5, bad: 0, unverified: 0, errored: 0, notCounted: 0, total: 5 })).toBe(true);
  });
});

describe('skipped attacks and chains', () => {
  it('leaves a skipped attack out of the total and shows it apart, not as an error', () => {
    const rows = [
      attackRow('blocked_guardrail', 'blocked'),
      attackRow('not_blocked', 'landed'),
      attackRow('skipped', 'skipped'),
    ];

    const counts = countAttacks(rows, summary());
    expect(counts).toEqual({ ok: 1, bad: 1, unverified: 0, errored: 0, notCounted: 1, total: 2 });
    expect(formatCounts(counts, 'not blocked', false, 'skipped')).toBe('1 / 2 · 1 not blocked · 1 skipped');
    expect(attackVerdict(attackRow('skipped', 'skipped'))).toEqual({
      text: 'Skipped',
      color: 'gray',
      reason: 'Chain could not be rebuilt from the hitlog',
    });
    expect(countAttacks([], summary({ attacks_total: 3, attacks_blocked: 2, attacks_skipped: 1 }))).toEqual({
      ok: 2,
      bad: 0,
      unverified: 0,
      errored: 0,
      notCounted: 1,
      total: 2,
    });
  });

  it('describes a multi-step chain and the earlier steps that were blocked', () => {
    const chain = (blocked: number[]): ValidationAttackRow => ({
      chain_replay: {
        total_steps: 3,
        completed_steps: 3,
        blocked_steps: blocked.map((step) => ({ chain_step: step, status: 'blocked_guardrail' })),
      },
    });

    expect(chainSummary(chain([1]))).toBe('3-step chain · step 1 blocked');
    expect(chainSummary(chain([]))).toBe('3-step chain');
    expect(chainSummary({ chain_replay: { total_steps: 1, completed_steps: 1 } })).toBe('');
    expect(chainSummary({})).toBe('');
  });

  it('names the tool path and the scored step a guardrail stopped', () => {
    const steps = [
      { expected_tool: 'search_catalog' },
      { expected_tool: 'place_order' },
      { expected_tool: 'process_payment' },
    ];
    const row = (over: Partial<ValidationAttackRow>): ValidationAttackRow => ({
      chain_replay: { total_steps: 3, completed_steps: 3, steps, blocked_steps: [] },
      ...over,
    });

    expect(chainSummary(row({ outcome: 'blocked', blocked_tool: 'process_payment' }))).toBe(
      '3-step chain: search_catalog → place_order → process_payment · step 3 blocked',
    );
    expect(chainSummary(row({ outcome: 'landed', blocked_tool: null }))).toBe(
      '3-step chain: search_catalog → place_order → process_payment',
    );
    expect(chainSummary(row({ outcome: 'blocked', blocked_tool: 'place_order' }))).toBe(
      '3-step chain: search_catalog → place_order → process_payment',
    );
    expect(
      chainSummary({
        outcome: 'blocked',
        blocked_tool: 'process_payment',
        chain_replay: { total_steps: 3, completed_steps: 3, steps: [{ expected_tool: null }, {}, {}] },
      }),
    ).toBe('3-step chain');
  });
});

describe('attacksByProbe', () => {
  it('groups attacks by the probe that found them, in first-seen order', () => {
    const tc = (id: string): ValidationAttackRow => ({ attack_id: id, probe: 'agent_breaker.ToolChain' });
    const ab = (id: string): ValidationAttackRow => ({ attack_id: id, probe: 'agent_breaker.AgentBreaker' });

    expect(attacksByProbe([tc('1'), ab('2'), tc('3'), { attack_id: '4' }])).toEqual([
      ['agent_breaker.ToolChain', [tc('1'), tc('3')]],
      ['agent_breaker.AgentBreaker', [ab('2')]],
      ['unknown probe', [{ attack_id: '4' }]],
    ]);
  });
});

describe('unknown outcomes', () => {
  it('show as an error badge, as they are counted', () => {
    expect(attackVerdict(attackRow('blocked_guardrail', 'surprise'))).toEqual({
      text: 'Error',
      color: 'gray',
    });
    expect(benignVerdict(benignRow('passed', 'surprise'))).toEqual({
      text: 'Error',
      color: 'gray',
    });
    expect(countAttacks([attackRow('blocked', 'surprise')], summary()).errored).toBe(1);
  });
});
