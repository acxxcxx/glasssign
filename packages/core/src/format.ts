import type { DecodedInvocationNode, InspectionReport } from './types.js';

const UNLIMITED_FLOOR = 1n << 100n;

export function shortAddress(addr: string | undefined): string {
  if (!addr) return 'unknown';
  if (addr.length <= 14) return addr;
  return `${addr.slice(0, 6)}…${addr.slice(-6)}`;
}

export function formatStroops(raw: string): string {
  try {
    const bi = BigInt(raw);
    if (bi >= UNLIMITED_FLOOR) return `UNLIMITED (${raw})`;
    const whole = bi / 10_000_000n;
    const frac = (bi < 0n ? -bi : bi) % 10_000_000n;
    if (frac === 0n) return `${whole.toLocaleString()} units (7 dec) [${raw} raw]`;
    const fracStr = frac.toString().padStart(7, '0').replace(/0+$/, '');
    return `${whole.toString()}.${fracStr} units [${raw} raw]`;
  } catch {
    return raw;
  }
}

export function buildHumanSummary(report: Omit<InspectionReport, 'humanSummary'>): string[] {
  const lines: string[] = [];

  if (report.hostCalls.length > 0) {
    for (const call of report.hostCalls) {
      if (call.kind === 'invoke_contract') {
        lines.push(
          `Root Soroban call: ${shortAddress(call.contractId)}.${call.functionName ?? 'unknown'}(${call.args.length} args)`,
        );
      } else {
        lines.push(`Root Soroban host function: ${call.kind}`);
      }
    }
  }

  for (const op of report.classicOps) {
    if (op.type === 'payment') {
      lines.push(
        `Classic payment: ${op.details.amount} ${op.details.asset} -> ${shortAddress(String(op.details.destination ?? ''))}`,
      );
    } else {
      lines.push(`Classic operation: ${op.type}`);
    }
  }

  // Prefer simulation events when present; fall back to auth-tree flows.
  const simFlows = report.assetFlows.filter((f) => f.source === 'simulation_event');
  const displayFlows = simFlows.length > 0 ? simFlows : report.assetFlows;

  for (const flow of displayFlows) {
    if (flow.kind === 'transfer') {
      lines.push(
        `Token transfer (${flow.source}): ${formatStroops(flow.amount)} on ${shortAddress(flow.contractId)} from ${shortAddress(flow.from)} -> ${shortAddress(flow.to)}`,
      );
    } else if (flow.kind === 'approve') {
      lines.push(
        `Token approval (${flow.source}): grants ${shortAddress(flow.spender)} allowance of ${formatStroops(flow.amount)} on ${shortAddress(flow.contractId)}${flow.expirationLedger ? ` until ledger ${flow.expirationLedger}` : ''}`,
      );
    } else if (flow.kind === 'burn') {
      lines.push(
        `Token burn (${flow.source}): burns ${formatStroops(flow.amount)} on ${shortAddress(flow.contractId)} from ${shortAddress(flow.from)}`,
      );
    } else if (flow.kind === 'mint') {
      lines.push(
        `Token mint (${flow.source}): mints ${formatStroops(flow.amount)} on ${shortAddress(flow.contractId)} to ${shortAddress(flow.to)}`,
      );
    }
  }

  if (report.findings.length === 0) {
    lines.push(`Verdict: ALLOW (risk 0/100) — no hidden nested calls or policy violations detected.`);
  } else {
    const dangerCount = report.findings.filter((f) => f.severity === 'DANGER').length;
    const warnCount = report.findings.filter((f) => f.severity === 'WARN').length;
    lines.push(
      `Verdict: ${report.verdict} (risk ${report.riskScore}/100) — ${dangerCount} DANGER, ${warnCount} WARN finding(s).`,
    );
  }

  return lines;
}

export function renderAuthTreeLines(
  node: DecodedInvocationNode,
  prefix = '',
  isLast = true,
): string[] {
  const connector = node.depth === 0 ? '' : isLast ? '└─ ' : '├─ ';
  const argsPreview = node.args
    .map((a) => (a.type === 'address' ? shortAddress(a.value) : a.value))
    .join(', ');
  const label =
    node.kind === 'contract'
      ? `${shortAddress(node.contractId)}.${node.functionName}(${argsPreview})`
      : `${node.kind}()`;
  const lines = [`${prefix}${connector}[d${node.depth}] ${label}`];

  const childPrefix = node.depth === 0 ? prefix : prefix + (isLast ? '   ' : '│  ');
  node.subInvocations.forEach((sub, idx) => {
    lines.push(...renderAuthTreeLines(sub, childPrefix, idx === node.subInvocations.length - 1));
  });
  return lines;
}

export function formatReportText(report: InspectionReport): string {
  const out: string[] = [];
  out.push(`Verdict : ${report.verdict} (risk ${report.riskScore}/100, policy=${report.policy}, network=${report.network})`);
  if (report.sourceAccount) out.push(`Source  : ${report.sourceAccount}`);
  if (report.simulation) {
    out.push(
      `Sim RPC : ${report.simulation.succeeded ? 'OK' : 'FAILED'} @ ledger ${report.simulation.latestLedger} (events=${report.simulation.eventCount}${report.simulation.minResourceFeeStroops ? `, minResourceFee=${report.simulation.minResourceFeeStroops}` : ''})`,
    );
  }
  out.push('');
  out.push('Summary:');
  for (const line of report.humanSummary) out.push(`  - ${line}`);

  if (report.authEntries.length > 0) {
    out.push('');
    out.push('Authorization Tree:');
    for (const entry of report.authEntries) {
      const cred =
        entry.credentialType === 'source_account'
          ? 'source_account'
          : `${entry.credentialType}(${shortAddress(entry.signerAddress)}, exp=${entry.signatureExpirationLedger ?? '?'}${entry.delegateCount !== undefined ? `, delegates=${entry.delegateCount}` : ''})`;
      out.push(`  Entry #${entry.index} [${cred}]`);
      for (const l of renderAuthTreeLines(entry.rootInvocation, '    ', true)) {
        out.push(l);
      }
    }
  }

  if (report.findings.length > 0) {
    out.push('');
    out.push('Findings:');
    for (const f of report.findings) {
      out.push(`  [${f.severity}] ${f.ruleId}: ${f.title}`);
      out.push(`      ${f.explanation}`);
    }
  }

  return out.join('\n');
}
