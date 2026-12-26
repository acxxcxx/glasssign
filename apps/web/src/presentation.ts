import type {
  AssetFlow,
  DecodedInvocationNode,
  InspectionReport,
  RuleFinding,
} from '@glasssign/core';
import type { ReportMetadata, TokenMetadata } from './metadata';

const UNLIMITED_FLOOR = 1n << 100n;

export function shortAddr(addr: string | undefined): string {
  if (!addr) return 'unknown';
  if (addr.length <= 10) return addr;
  return `${addr.slice(0, 4)}…${addr.slice(-4)}`;
}

export function isUnlimitedAmount(raw: string): boolean {
  try {
    return BigInt(raw) >= UNLIMITED_FLOOR;
  } catch {
    return false;
  }
}

export function formatTokenAmount(raw: string, meta?: TokenMetadata): string {
  try {
    const bi = BigInt(raw);
    if (bi >= UNLIMITED_FLOOR) {
      return meta?.symbol ? `Unlimited ${meta.symbol}` : 'Unlimited';
    }
    const decimals = meta?.decimals ?? 7;
    const scale = 10n ** BigInt(decimals);
    const neg = bi < 0n;
    const abs = neg ? -bi : bi;
    const whole = abs / scale;
    const frac = abs % scale;
    const wholeStr = whole.toLocaleString('en-US');
    const numStr =
      frac === 0n
        ? `${neg ? '-' : ''}${wholeStr}`
        : `${neg ? '-' : ''}${wholeStr}.${frac.toString().padStart(decimals, '0').replace(/0+$/, '')}`;
    return meta?.symbol ? `${numStr} ${meta.symbol}` : numStr;
  } catch {
    return raw;
  }
}

export function parseXlmToStroops(input: string): bigint | null {
  const trimmed = input.trim();
  if (!/^\d+(\.\d{1,7})?$/.test(trimmed)) return null;
  const [whole, frac = ''] = trimmed.split('.');
  return BigInt(whole!) * 10_000_000n + BigInt(frac.padEnd(7, '0'));
}

export function formatFeeXlm(stroops: string | undefined): string {
  if (!stroops) return '—';
  try {
    const formatted = formatTokenAmount(stroops, {
      contractId: 'native',
      symbol: 'XLM',
      decimals: 7,
      isNative: true,
    });
    return `${formatted} (${stroops} stroops)`;
  } catch {
    return `${stroops} stroops`;
  }
}

export interface MergedAssetFlow {
  id: string;
  kind: AssetFlow['kind'];
  contractId: string;
  from?: string;
  to?: string;
  spender?: string;
  amount: string;
  expirationLedger?: number;
  matchStatus: 'matched' | 'auth_only' | 'event_only' | 'mismatch';
  mismatchReason?: string;
  authAmount?: string;
  eventAmount?: string;
}

export interface ReconciledFlows {
  rows: MergedAssetFlow[];
  hasMismatch: boolean;
  mismatchWarnings: string[];
}

function sameEndpoint(a?: string, b?: string): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  return a === b;
}

function flowsExactMatch(auth: AssetFlow, ev: AssetFlow): boolean {
  if (auth.kind !== ev.kind || auth.contractId !== ev.contractId) return false;
  if (!sameEndpoint(auth.from, ev.from)) return false;
  if (auth.kind === 'approve') {
    if (!sameEndpoint(auth.spender, ev.spender)) return false;
    if (
      auth.expirationLedger !== undefined &&
      ev.expirationLedger !== undefined &&
      auth.expirationLedger !== ev.expirationLedger
    ) {
      return false;
    }
  } else if (!sameEndpoint(auth.to, ev.to)) {
    return false;
  }
  return auth.amount === ev.amount;
}

function flowsSameTargetDifferentAmount(auth: AssetFlow, ev: AssetFlow): boolean {
  if (auth.kind !== ev.kind || auth.contractId !== ev.contractId) return false;
  if (!sameEndpoint(auth.from, ev.from)) return false;
  if (auth.kind === 'approve') return sameEndpoint(auth.spender, ev.spender);
  return sameEndpoint(auth.to, ev.to);
}

export function reconcileAssetFlows(
  flows: AssetFlow[],
  simulationRan: boolean,
  tokens: Record<string, TokenMetadata>,
): ReconciledFlows {
  const authFlows = flows.filter((f) => f.source === 'auth');
  const eventFlows = flows.filter((f) => f.source === 'simulation_event');

  const usedEvents = new Set<number>();
  const usedAuths = new Set<number>();
  const rows: MergedAssetFlow[] = [];
  const mismatchWarnings: string[] = [];

  // Pass 1: exact matches between auth and simulation_event collapse into one row.
  authFlows.forEach((auth, ai) => {
    const ei = eventFlows.findIndex((ev, idx) => !usedEvents.has(idx) && flowsExactMatch(auth, ev));
    if (ei !== -1) {
      usedAuths.add(ai);
      usedEvents.add(ei);
      const ev = eventFlows[ei]!;
      rows.push({
        id: `matched-${ai}-${ei}`,
        kind: auth.kind,
        contractId: auth.contractId,
        from: auth.from ?? ev.from,
        to: auth.to ?? ev.to,
        spender: auth.spender ?? ev.spender,
        amount: auth.amount,
        expirationLedger: auth.expirationLedger ?? ev.expirationLedger,
        matchStatus: 'matched',
      });
    }
  });

  // Pass 2: same target/contract/kind but differing amounts -> explicit mismatch warning.
  authFlows.forEach((auth, ai) => {
    if (usedAuths.has(ai)) return;
    const ei = eventFlows.findIndex(
      (ev, idx) => !usedEvents.has(idx) && flowsSameTargetDifferentAmount(auth, ev),
    );
    if (ei !== -1) {
      usedAuths.add(ai);
      usedEvents.add(ei);
      const ev = eventFlows[ei]!;
      const meta = tokens[auth.contractId];
      const authFmt = formatTokenAmount(auth.amount, meta);
      const evFmt = formatTokenAmount(ev.amount, meta);
      const reason = `Authorization says ${authFmt}, but simulation emitted ${evFmt}.`;
      mismatchWarnings.push(reason);
      rows.push({
        id: `mismatch-${ai}-${ei}`,
        kind: ev.kind,
        contractId: ev.contractId,
        from: ev.from ?? auth.from,
        to: ev.to ?? auth.to,
        spender: ev.spender ?? auth.spender,
        amount: ev.amount,
        expirationLedger: ev.expirationLedger ?? auth.expirationLedger,
        matchStatus: 'mismatch',
        mismatchReason: reason,
        authAmount: auth.amount,
        eventAmount: ev.amount,
      });
    }
  });

  // Pass 3: remaining unmatched simulation events.
  eventFlows.forEach((ev, ei) => {
    if (usedEvents.has(ei)) return;
    const meta = tokens[ev.contractId];
    const evFmt = formatTokenAmount(ev.amount, meta);
    const reason = `Simulation emitted a ${ev.kind} of ${evFmt} with no matching authorization entry.`;
    if (ev.kind === 'transfer' || ev.kind === 'approve' || ev.kind === 'burn') {
      mismatchWarnings.push(reason);
    }
    rows.push({
      id: `event-${ei}`,
      kind: ev.kind,
      contractId: ev.contractId,
      from: ev.from,
      to: ev.to,
      spender: ev.spender,
      amount: ev.amount,
      expirationLedger: ev.expirationLedger,
      matchStatus: ev.kind === 'mint' ? 'event_only' : 'mismatch',
      mismatchReason: ev.kind === 'mint' ? undefined : reason,
      eventAmount: ev.amount,
    });
  });

  // Pass 4: remaining unmatched auth entries.
  authFlows.forEach((auth, ai) => {
    if (usedAuths.has(ai)) return;
    const meta = tokens[auth.contractId];
    const authFmt = formatTokenAmount(auth.amount, meta);
    const isMismatch = simulationRan;
    const reason = isMismatch
      ? `Authorization includes ${auth.kind} of ${authFmt}, but simulation did not emit a matching event.`
      : undefined;
    if (reason) mismatchWarnings.push(reason);
    rows.push({
      id: `auth-${ai}`,
      kind: auth.kind,
      contractId: auth.contractId,
      from: auth.from,
      to: auth.to,
      spender: auth.spender,
      amount: auth.amount,
      expirationLedger: auth.expirationLedger,
      matchStatus: isMismatch ? 'mismatch' : 'auth_only',
      mismatchReason: reason,
      authAmount: auth.amount,
    });
  });

  return {
    rows,
    hasMismatch: mismatchWarnings.length > 0,
    mismatchWarnings,
  };
}

export function findNodeByPath(
  report: InspectionReport,
  nodePath: string | undefined,
): { entryIndex: number; node: DecodedInvocationNode } | null {
  if (!nodePath) return null;
  for (const entry of report.authEntries) {
    const queue: DecodedInvocationNode[] = [entry.rootInvocation];
    while (queue.length > 0) {
      const curr = queue.shift()!;
      if (curr.path === nodePath) return { entryIndex: entry.index, node: curr };
      queue.push(...curr.subInvocations);
    }
  }
  return null;
}

export function describeFindingPlain(
  finding: RuleFinding,
  report: InspectionReport,
  metadata: ReportMetadata,
): string {
  const located = findNodeByPath(report, finding.nodePath);
  const node = located?.node;

  if (finding.ruleId === 'R02_UNLIMITED_APPROVAL' && node) {
    const meta = node.contractId ? metadata.tokens[node.contractId] : undefined;
    const spender = node.args[1]?.value;
    const amt = node.args[2]?.rawBigInt ?? node.args[2]?.value ?? '0';
    const amtInline = formatTokenAmount(amt, meta).replace(/^Unlimited\b/, 'unlimited');
    return `Grants ${shortAddr(spender)} ${amtInline} spending permission via a nested approve() call.`;
  }
  if (finding.ruleId === 'R03_EXCESSIVE_EXPIRATION') {
    const approveFlow = report.assetFlows.find((f) => f.kind === 'approve');
    if (approveFlow?.expirationLedger && report.simulation?.latestLedger) {
      const delta = approveFlow.expirationLedger - report.simulation.latestLedger;
      const days = Math.max(1, Math.round((delta * 5) / 86400));
      return `Approval stays active for ~${days} days (${delta.toLocaleString('en-US')} ledgers, until ledger #${approveFlow.expirationLedger}).`;
    }
  }
  if (finding.ruleId === 'R01_HIDDEN_NESTED_TRANSFER' && node) {
    const meta = node.contractId ? metadata.tokens[node.contractId] : undefined;
    const to = node.args[1]?.value;
    const amt = node.args[2]?.rawBigInt ?? node.args[2]?.value ?? '0';
    return `Sends ${formatTokenAmount(amt, meta)} to ${shortAddr(to)} inside a nested token transfer not declared by the top-level call.`;
  }
  if (finding.ruleId === 'R06_SIMULATED_OUTFLOW_MISMATCH') {
    const transferFlow = report.assetFlows.find(
      (f) => f.kind === 'transfer' && f.source === 'simulation_event',
    );
    if (transferFlow) {
      const meta = metadata.tokens[transferFlow.contractId];
      return `Simulation moved ${formatTokenAmount(transferFlow.amount, meta)} to ${shortAddr(transferFlow.to)}, which does not match a benign top-level transfer.`;
    }
  }
  if (finding.ruleId === 'R04_SMART_ACCOUNT_TAKEOVER' && node) {
    const fn = node.functionName ?? 'privileged call';
    const target = node.contractId ? shortAddr(node.contractId) : 'smart account';
    return `Calls ${fn}() on ${target}, which can modify signers or authorization rules.`;
  }
  if (finding.ruleId === 'R11_INTENT_VIOLATION') {
    const primaryToken =
      (finding.contractId && metadata.tokens[finding.contractId]) ||
      Object.values(metadata.tokens)[0];
    let text = finding.explanation.replace(/\b[GC][A-Z2-7]{55}\b/g, (addr) => shortAddr(addr));
    if (primaryToken) {
      text = text.replace(/\b(\d{6,})\b/g, (num) => formatTokenAmount(num, primaryToken));
    }
    return text;
  }
  return finding.explanation;
}

export function buildOutcomeSentence(
  report: InspectionReport,
  metadata: ReportMetadata,
  reconciled: ReconciledFlows,
): string {
  const dangerFindings = report.findings.filter((f) => f.severity === 'DANGER');

  // 1. Smart-account takeover findings take priority for headline clarity.
  const takeoverFindings = dangerFindings.filter((f) => f.ruleId === 'R04_SMART_ACCOUNT_TAKEOVER');
  if (takeoverFindings.length > 0) {
    const fns = [...new Set(takeoverFindings.map((f) => f.functionName).filter(Boolean))];
    const target = takeoverFindings[0]?.contractId;
    const fnList = fns.length > 0 ? fns.join(' and ') : 'account permissions';
    return `A hidden call changes ${fnList} on ${shortAddr(target)}.`;
  }

  // 2. Classic account hijack.
  const classicHijack = dangerFindings.find((f) => f.ruleId === 'R08_CLASSIC_ACCOUNT_HIJACK');
  if (classicHijack) {
    const mergeOp = report.classicOps.find((op) => op.type === 'accountMerge');
    if (mergeOp) {
      return `This transaction merges your entire account into ${shortAddr(String(mergeOp.details.destination ?? ''))}.`;
    }
    return 'This transaction changes classic account signers or thresholds.';
  }

  // 3. Contract upgrade / deploy.
  if (dangerFindings.some((f) => f.ruleId === 'R05_CONTRACT_UPGRADE_OR_DEPLOY')) {
    return 'This transaction upgrades contract code or deploys a contract.';
  }

  // 4. Token approvals (especially hidden unlimited approvals).
  const approveRow = reconciled.rows.find((r) => r.kind === 'approve');
  if (approveRow) {
    const meta = metadata.tokens[approveRow.contractId];
    const amt = formatTokenAmount(approveRow.amount, meta);
    const amtInline = amt.replace(/^Unlimited\b/, 'unlimited');
    const hidden = dangerFindings.some((f) => f.ruleId === 'R02_UNLIMITED_APPROVAL');
    if (hidden) {
      return `A hidden call approves ${shortAddr(approveRow.spender)} to spend ${amtInline}.`;
    }
    return `You approve ${shortAddr(approveRow.spender)} to spend ${amtInline}.`;
  }

  // 5. Token transfers (distinguish clean transfer, hidden drain, and intent violation).
  const transferRow = reconciled.rows.find((r) => r.kind === 'transfer');
  if (transferRow) {
    const meta = metadata.tokens[transferRow.contractId];
    const amt = formatTokenAmount(transferRow.amount, meta);
    const hiddenDrain = dangerFindings.some(
      (f) => f.ruleId === 'R01_HIDDEN_NESTED_TRANSFER' || f.ruleId === 'R06_SIMULATED_OUTFLOW_MISMATCH',
    );
    if (hiddenDrain) {
      return `A hidden call sends ${amt} to ${shortAddr(transferRow.to)}.`;
    }
    const intentViolation = dangerFindings.some((f) => f.ruleId === 'R11_INTENT_VIOLATION');
    if (intentViolation) {
      return `This transaction tries to send ${amt} to ${shortAddr(transferRow.to)}, outside your intent.`;
    }
    return `You send ${amt} to ${shortAddr(transferRow.to)}.`;
  }

  // 6. Classic payment.
  const paymentOp = report.classicOps.find((op) => op.type === 'payment');
  if (paymentOp) {
    const rawAmt = String(paymentOp.details.amount ?? '0').replace(/\.?0+$/, '');
    const asset = String(paymentOp.details.asset ?? 'XLM');
    return `You send ${rawAmt} ${asset} to ${shortAddr(String(paymentOp.details.destination ?? ''))}.`;
  }

  // 7. Generic Soroban host call fallback.
  const rootCall = report.hostCalls[0];
  if (rootCall?.kind === 'invoke_contract') {
    return `You call ${rootCall.functionName ?? 'contract'}() on ${shortAddr(rootCall.contractId)}.`;
  }

  if (report.simulation && !report.simulation.succeeded) {
    return 'Simulation failed; this transaction cannot be verified.';
  }

  return 'This transaction contains no token transfers or contract calls.';
}

export function verdictSubtitle(verdict: InspectionReport['verdict']): string {
  if (verdict === 'ALLOW') return 'No policy violations found.';
  if (verdict === 'REVIEW') return 'Manual review required before signing.';
  return 'Policy violations found. Signing is not permitted under this policy.';
}
