import type {
  AssetFlow,
  ClassicOpSummary,
  DecodedAuthEntry,
  DecodedHostCall,
  DecodedInvocationNode,
  PolicyConfig,
  RuleFinding,
  SimulationSummary,
  Verdict,
} from './types.js';

const I128_MAX = (1n << 127n) - 1n;
const U128_MAX = (1n << 128n) - 1n;
const UNLIMITED_FLOOR = 1n << 100n;

const EXPLICIT_TRANSFER_ROOT_HINTS = [
  'transfer',
  'send',
  'pay',
  'tip',
  'swap',
  'deposit',
  'supply',
  'stake',
  'repay',
  'contribute',
  'buy',
  'donate',
  'escrow',
  'bridge',
  'mint',
];

const PRIVILEGED_ACCOUNT_FNS = new Set([
  'add_signer',
  'remove_signer',
  'update_signer',
  'add_context_rule',
  'update_context_rule',
  'remove_context_rule',
  'set_admin',
  'transfer_ownership',
  'set_owner',
  'revoke_signer',
  'install_policy',
  'add_policy',
]);

const UPGRADE_FNS = new Set([
  'update_current_contract_wasm',
  'upgrade',
  'upgrade_wasm',
  'set_wasm',
  'migrate',
]);

export interface EvaluateRulesInput {
  policy: PolicyConfig;
  hostCalls: DecodedHostCall[];
  classicOps: ClassicOpSummary[];
  authEntries: DecodedAuthEntry[];
  assetFlows: AssetFlow[];
  feeStroops?: string;
  simulation?: SimulationSummary;
}

export interface EvaluationResult {
  findings: RuleFinding[];
  riskScore: number;
  verdict: Verdict;
}

function parseBigIntSafe(v: string | undefined): bigint | null {
  if (!v) return null;
  try {
    return BigInt(v);
  } catch {
    return null;
  }
}

function rootImpliesOutflow(rootFn: string | undefined): boolean {
  if (!rootFn) return false;
  const lower = rootFn.toLowerCase();
  return EXPLICIT_TRANSFER_ROOT_HINTS.some((hint) => lower.includes(hint));
}

function rootArgsContainAddress(root: DecodedInvocationNode, target: string | undefined): boolean {
  if (!target) return false;
  return root.args.some((a) => a.value === target);
}

function rootArgsMaxNumeric(root: DecodedInvocationNode): bigint | null {
  let max: bigint | null = null;
  for (const arg of root.args) {
    if (arg.rawBigInt !== undefined) {
      const v = parseBigIntSafe(arg.rawBigInt);
      if (v !== null && v > 0n && (max === null || v > max)) {
        max = v;
      }
    }
  }
  return max;
}

function maxTreeDepth(node: DecodedInvocationNode): number {
  if (node.subInvocations.length === 0) return node.depth;
  return Math.max(...node.subInvocations.map(maxTreeDepth));
}

export function evaluateRules(input: EvaluateRulesInput): EvaluationResult {
  const { policy, hostCalls, classicOps, authEntries, assetFlows, feeStroops, simulation } = input;
  const findings: RuleFinding[] = [];
  const currentLedger = simulation?.latestLedger;

  // Fail closed if simulation was attempted and failed.
  if (simulation && !simulation.succeeded) {
    findings.push({
      ruleId: 'R10_UNSIMULATED_BLIND_CALL',
      severity: 'DANGER',
      title: 'RPC simulation failed',
      explanation: `Simulation against ${simulation.rpcUrl} reverted or failed: ${simulation.error ?? 'unknown error'}. Never sign a transaction whose execution cannot be simulated.`,
    });
  }

  // R10: Offline Soroban call with zero auth entries and no simulation.
  if (!simulation && hostCalls.length > 0 && authEntries.length === 0) {
    findings.push({
      ruleId: 'R10_UNSIMULATED_BLIND_CALL',
      severity: 'WARN',
      title: 'Unsimulated Soroban host call',
      explanation:
        'This envelope invokes a Soroban contract with no populated SorobanAuthorizationEntry items and has not been simulated against RPC. Hidden sub-invocations may appear during simulation.',
      contractId: hostCalls[0]?.contractId,
      functionName: hostCalls[0]?.functionName,
    });
  }

  // Walk every auth entry tree.
  for (const entry of authEntries) {
    const root = entry.rootInvocation;

    // R03: Check signatureExpirationLedger on address / Protocol 30 delegated credentials.
    if (
      entry.credentialType !== 'source_account' &&
      entry.signatureExpirationLedger !== undefined &&
      currentLedger !== undefined
    ) {
      const delta = entry.signatureExpirationLedger - currentLedger;
      if (delta > policy.dangerExpirationLedgers) {
        findings.push({
          ruleId: 'R03_EXCESSIVE_EXPIRATION',
          severity: 'DANGER',
          title: 'Excessive authorization signature lifetime',
          explanation: `Authorization entry #${entry.index} expires at ledger ${entry.signatureExpirationLedger} (+${delta.toLocaleString()} ledgers, ~${Math.round((delta * 5) / 86400)} days), exceeding the ${policy.name} limit of ${policy.dangerExpirationLedgers.toLocaleString()} ledgers.`,
          nodePath: root.path,
          contractId: root.contractId,
          functionName: root.functionName,
        });
      } else if (delta > policy.warnExpirationLedgers) {
        findings.push({
          ruleId: 'R03_EXCESSIVE_EXPIRATION',
          severity: 'WARN',
          title: 'Long authorization signature lifetime',
          explanation: `Authorization entry #${entry.index} remains valid for +${delta.toLocaleString()} ledgers beyond current ledger ${currentLedger}.`,
          nodePath: root.path,
          contractId: root.contractId,
          functionName: root.functionName,
        });
      }
    }

    // R09: Deep auth nesting.
    const depth = maxTreeDepth(root);
    if (depth > policy.maxAuthDepth) {
      findings.push({
        ruleId: 'R09_EXCESSIVE_FEE_OR_DEPTH',
        severity: 'WARN',
        title: 'Deeply nested authorization tree',
        explanation: `Authorization tree depth is ${depth}, exceeding ${policy.name} threshold (${policy.maxAuthDepth}).`,
        nodePath: root.path,
      });
    }

    function visit(node: DecodedInvocationNode) {
      const fn = node.functionName ?? '';
      const fnLower = fn.toLowerCase();

      // R05: CreateContract host function or WASM upgrade inside auth tree.
      if (node.kind === 'create_contract' || node.kind === 'create_contract_v2') {
        if (!(node.depth === 0 && policy.allowRootPrivilegeOps)) {
          findings.push({
            ruleId: 'R05_CONTRACT_UPGRADE_OR_DEPLOY',
            severity: 'DANGER',
            title: 'Contract deployment authorized in auth tree',
            explanation: `Node ${node.path} authorizes ${node.kind} at depth ${node.depth}.`,
            nodePath: node.path,
            functionName: node.kind,
          });
        }
      } else if (UPGRADE_FNS.has(fnLower)) {
        const allowed = node.depth === 0 && policy.allowRootPrivilegeOps;
        findings.push({
          ruleId: 'R05_CONTRACT_UPGRADE_OR_DEPLOY',
          severity: allowed ? 'INFO' : 'DANGER',
          title:
            node.depth > 0
              ? 'Hidden nested contract code upgrade'
              : 'Contract code upgrade requested',
          explanation: `Node ${node.path} invokes privileged upgrade function '${fn}' on ${node.contractId ?? 'unknown contract'} at depth ${node.depth}.`,
          nodePath: node.path,
          contractId: node.contractId,
          functionName: fn,
        });
      }

      // R04: Smart-account signer / context-rule / admin takeover.
      if (PRIVILEGED_ACCOUNT_FNS.has(fnLower)) {
        const allowed = node.depth === 0 && policy.allowRootPrivilegeOps;
        findings.push({
          ruleId: 'R04_SMART_ACCOUNT_TAKEOVER',
          severity: allowed ? 'INFO' : 'DANGER',
          title:
            node.depth > 0
              ? 'Hidden nested smart-account privilege takeover'
              : 'Smart-account signer or rule mutation',
          explanation: `Node ${node.path} invokes '${fn}' on ${node.contractId ?? 'unknown contract'} at depth ${node.depth}${node.depth > 0 ? ` inside root call '${root.functionName ?? 'unknown'}'` : ''}. This can grant an attacker signing control over the account.`,
          nodePath: node.path,
          contractId: node.contractId,
          functionName: fn,
        });
      }

      // R01: Hidden nested token transfer / burn.
      if (node.depth >= 1 && (fnLower === 'transfer' || fnLower === 'transfer_from' || fnLower === 'burn' || fnLower === 'burn_from')) {
        const recipient = fnLower === 'transfer' ? node.args[1]?.value : fnLower === 'transfer_from' ? node.args[2]?.value : undefined;
        const amountStr = fnLower === 'transfer' ? node.args[2]?.rawBigInt : fnLower === 'transfer_from' ? node.args[3]?.rawBigInt : node.args[1]?.rawBigInt;
        const amount = parseBigIntSafe(amountStr);
        const rootExpectsOutflow = rootImpliesOutflow(root.functionName);
        const recipientDeclaredAtRoot = recipient ? rootArgsContainAddress(root, recipient) : true;
        const rootMaxAmount = rootArgsMaxNumeric(root);
        const amountExceedsRoot = amount !== null && rootMaxAmount !== null && amount > rootMaxAmount;

        if (!rootExpectsOutflow || !recipientDeclaredAtRoot || amountExceedsRoot) {
          findings.push({
            ruleId: 'R01_HIDDEN_NESTED_TRANSFER',
            severity: 'DANGER',
            title: `Hidden nested token ${fnLower} inside '${root.functionName ?? 'contract call'}'`,
            explanation: `Root call '${root.functionName ?? 'unknown'}' secretly embeds a nested '${fn}' on token ${node.contractId ?? 'unknown'} (amount=${amountStr ?? '?'}${recipient ? `, to=${recipient}` : ''}).`,
            nodePath: node.path,
            contractId: node.contractId,
            functionName: fn,
          });
        }
      }

      // R02 & R03: SEP-41 approve inspection.
      if (fnLower === 'approve' && node.args.length >= 4) {
        const spender = node.args[1]?.value ?? 'unknown';
        const amount = parseBigIntSafe(node.args[2]?.rawBigInt);
        const expLedger = parseBigIntSafe(node.args[3]?.rawBigInt);

        if (policy.forbidApprovals) {
          findings.push({
            ruleId: 'R02_UNLIMITED_APPROVAL',
            severity: 'DANGER',
            title: 'SEP-41 token approval forbidden by policy',
            explanation: `Policy '${policy.name}' forbids token approvals, but ${node.path} authorizes approve(spender=${spender}, amount=${amount?.toString() ?? '?'}).`,
            nodePath: node.path,
            contractId: node.contractId,
            functionName: fn,
          });
        } else if (
          amount !== null &&
          (amount >= UNLIMITED_FLOOR || amount === I128_MAX || amount === U128_MAX || amount > policy.maxApprovalAmount)
        ) {
          const isMax = amount >= UNLIMITED_FLOOR;
          findings.push({
            ruleId: 'R02_UNLIMITED_APPROVAL',
            severity: 'DANGER',
            title: isMax ? 'Unlimited SEP-41 token approval (i128::MAX)' : 'Oversized SEP-41 token approval',
            explanation: `Node ${node.path} authorizes ${spender} to spend ${isMax ? 'UNLIMITED (' + amount.toString() + ')' : amount.toString()} units of token ${node.contractId ?? 'unknown'} inside '${root.functionName ?? 'root'}'.`,
            nodePath: node.path,
            contractId: node.contractId,
            functionName: fn,
          });
        }

        if (expLedger !== null && currentLedger !== undefined) {
          const delta = Number(expLedger - BigInt(currentLedger));
          if (delta > policy.dangerExpirationLedgers) {
            findings.push({
              ruleId: 'R03_EXCESSIVE_EXPIRATION',
              severity: 'DANGER',
              title: 'Excessive SEP-41 approval expiration horizon',
              explanation: `Allowance on ${node.contractId ?? 'token'} for ${spender} stays active until ledger ${expLedger.toString()} (+${delta.toLocaleString()} ledgers, ~${Math.round((delta * 5) / 86400)} days).`,
              nodePath: node.path,
              contractId: node.contractId,
              functionName: fn,
            });
          } else if (delta > policy.warnExpirationLedgers) {
            findings.push({
              ruleId: 'R03_EXCESSIVE_EXPIRATION',
              severity: 'WARN',
              title: 'Long SEP-41 approval expiration horizon',
              explanation: `Allowance stays active for +${delta.toLocaleString()} ledgers (until ledger ${expLedger.toString()}).`,
              nodePath: node.path,
              contractId: node.contractId,
              functionName: fn,
            });
          }
        }
      }

      // R07: Unallowlisted nested contract.
      if (
        node.depth >= 1 &&
        node.contractId &&
        policy.allowedNestedContracts !== null &&
        !policy.allowedNestedContracts.includes(node.contractId)
      ) {
        findings.push({
          ruleId: 'R07_UNALLOWLISTED_NESTED_CONTRACT',
          severity: 'DANGER',
          title: 'Nested call to non-allowlisted contract',
          explanation: `Sub-invocation ${node.path} calls ${node.contractId}.${fn}(), which is not in the '${policy.name}' allowlist.`,
          nodePath: node.path,
          contractId: node.contractId,
          functionName: fn,
        });
      }

      for (const sub of node.subInvocations) visit(sub);
    }

    visit(root);
  }

  // R06: Simulated outflow checks (per-tx cap for agents & unexpected outflows).
  const simTransfers = assetFlows.filter(
    (f) => f.source === 'simulation_event' && (f.kind === 'transfer' || f.kind === 'burn'),
  );
  if (simTransfers.length > 0 && authEntries.length > 0) {
    const primaryRoot = authEntries[0]?.rootInvocation;
    for (const flow of simTransfers) {
      const amt = parseBigIntSafe(flow.amount);
      if (policy.maxPerTxOutflow !== null && amt !== null && amt > policy.maxPerTxOutflow) {
        findings.push({
          ruleId: 'R06_SIMULATED_OUTFLOW_MISMATCH',
          severity: 'DANGER',
          title: 'Simulated outflow exceeds per-tx policy cap',
          explanation: `Simulation debits ${flow.amount} units of ${flow.contractId}, exceeding '${policy.name}' cap (${policy.maxPerTxOutflow.toString()}).`,
          contractId: flow.contractId,
          functionName: flow.kind,
        });
      }
      if (primaryRoot && !rootImpliesOutflow(primaryRoot.functionName)) {
        findings.push({
          ruleId: 'R06_SIMULATED_OUTFLOW_MISMATCH',
          severity: 'DANGER',
          title: 'Unexpected simulated token outflow',
          explanation: `Calling '${primaryRoot.functionName ?? 'unknown'}' caused a simulated ${flow.kind} of ${flow.amount} units on ${flow.contractId} from ${flow.from ?? 'user'} to ${flow.to ?? 'recipient'}.`,
          contractId: flow.contractId,
          functionName: flow.kind,
        });
      }
    }
  }

  // R08: Classic operation hijacking checks.
  for (const op of classicOps) {
    if (op.type === 'accountMerge') {
      findings.push({
        ruleId: 'R08_CLASSIC_ACCOUNT_HIJACK',
        severity: 'DANGER',
        title: 'Classic AccountMerge drains entire account',
        explanation: `Operation #${op.operationIndex} merges the entire account and all remaining XLM into ${String(op.details.destination ?? 'unknown')}.`,
        nodePath: `op[${op.operationIndex}]`,
        functionName: op.type,
      });
    } else if (op.type === 'setOptions') {
      const masterZero = op.details.masterWeight === 0;
      const addsSigner = typeof op.details.signerWeight === 'number' && op.details.signerWeight > 0;
      if (masterZero || addsSigner) {
        findings.push({
          ruleId: 'R08_CLASSIC_ACCOUNT_HIJACK',
          severity: 'DANGER',
          title: 'Classic SetOptions modifies account signers or master weight',
          explanation: `Operation #${op.operationIndex} alters account control (${masterZero ? 'sets masterWeight=0 (locks out master key)' : ''}${masterZero && addsSigner ? ', ' : ''}${addsSigner ? `adds signer ${String(op.details.signerKey ?? '')} weight=${op.details.signerWeight}` : ''}).`,
          nodePath: `op[${op.operationIndex}]`,
          functionName: op.type,
        });
      }
    } else if (op.type === 'clawback') {
      findings.push({
        ruleId: 'R08_CLASSIC_ACCOUNT_HIJACK',
        severity: 'WARN',
        title: 'Classic Clawback operation present',
        explanation: `Operation #${op.operationIndex} claws back ${String(op.details.amount ?? '?')} ${String(op.details.asset ?? '')} from ${String(op.details.from ?? '?')}.`,
        nodePath: `op[${op.operationIndex}]`,
        functionName: op.type,
      });
    }
  }

  // R09: Excessive fee check.
  const effectiveFee = parseBigIntSafe(simulation?.minResourceFeeStroops) ?? parseBigIntSafe(feeStroops);
  if (effectiveFee !== null && effectiveFee > policy.maxFeeStroops) {
    findings.push({
      ruleId: 'R09_EXCESSIVE_FEE_OR_DEPTH',
      severity: 'WARN',
      title: 'High transaction fee',
      explanation: `Fee of ${effectiveFee.toString()} stroops exceeds '${policy.name}' warning ceiling (${policy.maxFeeStroops.toString()} stroops).`,
    });
  }

  // Deduplicate identical (ruleId, nodePath, contractId, functionName) findings.
  const deduped: RuleFinding[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    const key = `${f.ruleId}|${f.nodePath ?? ''}|${f.contractId ?? ''}|${f.functionName ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(f);
    }
  }

  let riskScore = 0;
  let hasDanger = false;
  let hasWarn = false;
  for (const f of deduped) {
    if (f.severity === 'DANGER') {
      hasDanger = true;
      riskScore += 45;
    } else if (f.severity === 'WARN') {
      hasWarn = true;
      riskScore += 20;
    } else {
      riskScore += 5;
    }
  }
  riskScore = Math.min(100, riskScore);

  const verdict: Verdict = hasDanger ? 'BLOCK' : hasWarn ? 'REVIEW' : 'ALLOW';
  return { findings: deduped, riskScore, verdict };
}
