import {
  Asset,
  FeeBumpTransaction,
  Networks,
  Transaction,
  TransactionBuilder,
  rpc,
  xdr,
} from '@stellar/stellar-sdk';
import { buildHumanSummary } from './format.js';
import { resolvePolicy } from './policies.js';
import { DEFAULT_RPC_URLS, diagnosticEventToAssetFlow } from './rpc.js';
import { evaluateRules } from './rules.js';
import type {
  AssetFlow,
  DecodedAuthEntry,
  DecodedInvocationNode,
  GuardedSignBlockCode,
  InspectionReport,
  NetworkName,
  PolicyConfig,
  PolicyProfileName,
  RuleFinding,
  SigningIntent,
  SimulationSummary,
} from './types.js';
import {
  NETWORK_PASSPHRASES,
  decodeAuthEntry,
  decodeTransactionEnvelope,
  extractAssetFlowsFromAuthTree,
} from './xdr.js';

export type GuardedSigner =
  | ((assembledTx: Transaction) => Promise<Transaction | string> | Transaction | string)
  | {
      signTransaction: (
        xdr: string,
        opts?: { networkPassphrase: string },
      ) => Promise<string> | string;
    }
  | {
      sign: (...args: never[]) => unknown;
      publicKey: () => string;
    };

export interface GuardedSignOptions {
  network?: NetworkName;
  rpcUrl?: string;
  simulate?: (tx: Transaction) => Promise<rpc.Api.SimulateTransactionResponse>;
  allowReview?: boolean;
}

export interface GuardedSignResult {
  signedXdr: string;
  signedTx: Transaction;
  assembledXdr: string;
  inspectedAuthEntriesXdr: string[];
  report: InspectionReport;
}

export class GuardedSignBlockedError extends Error {
  readonly code: GuardedSignBlockCode;
  readonly reasons: string[];
  readonly report?: InspectionReport;

  constructor(code: GuardedSignBlockCode, reasons: string[], report?: InspectionReport) {
    super(`GlassSign blocked signing (${code}): ${reasons.join('; ')}`);
    this.name = 'GuardedSignBlockedError';
    this.code = code;
    this.reasons = reasons;
    this.report = report;
  }
}

const SEP41_TRANSFER_FNS = new Set(['transfer', 'transfer_from']);
const SEP41_APPROVE_FNS = new Set(['approve']);

function formatUnknownError(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object') {
    const rec = err as Record<string, unknown>;
    if (typeof rec.message === 'string') return rec.message;
    try {
      return JSON.stringify(err);
    } catch {
      return String(err);
    }
  }
  return String(err);
}

function parseBigIntSafe(v: string | undefined): bigint | null {
  if (!v) return null;
  try {
    return BigInt(v);
  } catch {
    return null;
  }
}

function parseClassicAmountStroops(amountStr: string | undefined): bigint | null {
  if (!amountStr) return null;
  const trimmed = amountStr.trim();
  if (!/^\d+(\.\d{1,7})?$/.test(trimmed)) return null;
  const [whole, frac = ''] = trimmed.split('.');
  return BigInt(whole!) * 10_000_000n + BigInt(frac.padEnd(7, '0'));
}

function resolveIntentAssetContractId(asset: string, network: NetworkName): string {
  const trimmed = asset.trim();
  if (trimmed.toUpperCase() === 'XLM' || trimmed.toLowerCase() === 'native') {
    return Asset.native().contractId(NETWORK_PASSPHRASES[network]);
  }
  return trimmed;
}

function detectNetworkFromTx(tx: Transaction): NetworkName {
  return tx.networkPassphrase === Networks.PUBLIC ? 'mainnet' : 'testnet';
}

function extractRawAuthEntries(tx: Transaction): xdr.SorobanAuthorizationEntry[] {
  const out: xdr.SorobanAuthorizationEntry[] = [];
  for (const op of tx.operations) {
    if (op.type === 'invokeHostFunction' && op.auth) {
      out.push(...op.auth);
    }
  }
  return out;
}

function extractHostFunctionXdrs(tx: Transaction): string[] {
  const out: string[] = [];
  for (const op of tx.operations) {
    if (op.type === 'invokeHostFunction') {
      out.push(op.func.toXDR('base64'));
    }
  }
  return out;
}

function hasInvokeHostFunction(tx: Transaction): boolean {
  return tx.operations.some((op) => op.type === 'invokeHostFunction');
}

function intentViolation(
  title: string,
  explanation: string,
  extra?: { nodePath?: string; contractId?: string; functionName?: string },
): RuleFinding {
  return {
    ruleId: 'R11_INTENT_VIOLATION',
    severity: 'DANGER',
    title,
    explanation,
    ...extra,
  };
}

export interface EvaluateIntentInput {
  intent: SigningIntent;
  network: NetworkName;
  sourceAccount: string;
  hostCalls: InspectionReport['hostCalls'];
  classicOps: InspectionReport['classicOps'];
  authEntries: DecodedAuthEntry[];
  eventFlows: AssetFlow[];
  diagnosticEvents: rpc.DiagnosticEventInfo[];
}

/**
 * Default-deny comparison of every auth node, host call, classic operation, and
 * simulated event against the caller's explicit spend intent. Never trusts
 * contract function names to allow outflows or nested calls.
 */
export function evaluateIntent(input: EvaluateIntentInput): RuleFinding[] {
  const {
    intent,
    network,
    sourceAccount,
    hostCalls,
    classicOps,
    authEntries,
    eventFlows,
    diagnosticEvents,
  } = input;
  const findings: RuleFinding[] = [];

  if (!intent.asset || intent.asset.trim().length === 0) {
    findings.push(intentViolation('Invalid intent asset', 'Intent must specify an asset.'));
    return findings;
  }
  if (intent.maxSpend < 0n) {
    findings.push(intentViolation('Invalid intent maxSpend', 'Intent maxSpend cannot be negative.'));
    return findings;
  }

  const assetContractId = resolveIntentAssetContractId(intent.asset, network);
  const allowedContracts = new Set(intent.contracts);
  const allowedRecipients = new Set(intent.recipients);
  const isNativeIntent =
    intent.asset.trim().toUpperCase() === 'XLM' ||
    intent.asset.trim().toLowerCase() === 'native' ||
    assetContractId === Asset.native().contractId(NETWORK_PASSPHRASES[network]);

  const controlledAddresses = new Set<string>([sourceAccount]);
  for (const entry of authEntries) {
    if (entry.signerAddress) controlledAddresses.add(entry.signerAddress);
  }

  let authOutflow = 0n;
  let classicOutflow = 0n;

  // 1. Classic operations: only payment matching asset/recipient/maxSpend is explainable.
  for (const op of classicOps) {
    if (op.type !== 'payment') {
      findings.push(
        intentViolation(
          `Classic ${op.type} not allowed by intent`,
          `Operation op[${op.operationIndex}] is '${op.type}', which cannot be explained by a spend intent.`,
          { nodePath: `op[${op.operationIndex}]`, functionName: op.type },
        ),
      );
      continue;
    }

    const opAsset = String(op.details.asset ?? '');
    const assetMatches = isNativeIntent ? opAsset === 'XLM' : opAsset === intent.asset;
    if (!assetMatches) {
      findings.push(
        intentViolation(
          'Classic payment asset mismatch',
          `Operation op[${op.operationIndex}] pays '${opAsset}', but intent only allows '${intent.asset}'.`,
          { nodePath: `op[${op.operationIndex}]`, functionName: 'payment' },
        ),
      );
    }

    const dest = String(op.details.destination ?? '');
    if (!allowedRecipients.has(dest)) {
      findings.push(
        intentViolation(
          'Unknown recipient in classic payment',
          `Operation op[${op.operationIndex}] sends funds to ${dest}, which is not in intent.recipients.`,
          { nodePath: `op[${op.operationIndex}]`, functionName: 'payment' },
        ),
      );
    }

    const stroops = parseClassicAmountStroops(String(op.details.amount ?? ''));
    if (stroops === null) {
      findings.push(
        intentViolation(
          'Unparseable classic payment amount',
          `Operation op[${op.operationIndex}] has invalid payment amount.`,
          { nodePath: `op[${op.operationIndex}]`, functionName: 'payment' },
        ),
      );
    } else {
      classicOutflow += stroops;
    }
  }

  // 2. Top-level Soroban host calls: only allowlisted contracts or direct asset contract.
  for (const call of hostCalls) {
    if (call.kind !== 'invoke_contract') {
      findings.push(
        intentViolation(
          `Host function ${call.kind} not allowed by intent`,
          `Operation #${call.operationIndex} executes ${call.kind}, which cannot be explained by a spend intent.`,
          { functionName: call.kind },
        ),
      );
      continue;
    }

    if (
      !call.contractId ||
      (!allowedContracts.has(call.contractId) && call.contractId !== assetContractId)
    ) {
      findings.push(
        intentViolation(
          'Unknown contract in transaction',
          `Operation #${call.operationIndex} calls contract ${call.contractId ?? 'unknown'}, which is not in intent.contracts.`,
          { contractId: call.contractId, functionName: call.functionName },
        ),
      );
    }
  }

  // 3. Every node in every SorobanAuthorizationEntry tree (default-deny).
  function validateTokenTransferNode(node: DecodedInvocationNode): void {
    const fn = (node.functionName ?? '').toLowerCase();
    const to = fn === 'transfer' ? node.args[1]?.value : node.args[2]?.value;
    const rawAmount = fn === 'transfer' ? node.args[2]?.rawBigInt : node.args[3]?.rawBigInt;
    const amount = parseBigIntSafe(rawAmount);

    if (!to || !allowedRecipients.has(to)) {
      findings.push(
        intentViolation(
          'Unknown recipient in authorized transfer',
          `Node ${node.path} transfers to ${to ?? 'unknown'}, which is not in intent.recipients.`,
          { nodePath: node.path, contractId: node.contractId, functionName: node.functionName },
        ),
      );
    }

    if (amount === null || amount < 0n) {
      findings.push(
        intentViolation(
          'Unparseable transfer amount',
          `Node ${node.path} has a non-numeric or negative transfer amount.`,
          { nodePath: node.path, contractId: node.contractId, functionName: node.functionName },
        ),
      );
      return;
    }

    authOutflow += amount;
  }

  function visitNode(node: DecodedInvocationNode): void {
    if (node.kind !== 'contract' || !node.contractId) {
      findings.push(
        intentViolation(
          `Unauthorized host action '${node.kind}'`,
          `Node ${node.path} authorizes ${node.kind}, which cannot be explained by a spend intent.`,
          { nodePath: node.path, functionName: node.kind },
        ),
      );
      return;
    }

    const fnLower = (node.functionName ?? '').toLowerCase();

    // Any approval at any depth on any contract is strictly forbidden by a spend intent.
    if (SEP41_APPROVE_FNS.has(fnLower)) {
      findings.push(
        intentViolation(
          'Token approval forbidden by spend intent',
          `Node ${node.path} invokes ${node.functionName}() on ${node.contractId}; spend intents do not permit approvals.`,
          { nodePath: node.path, contractId: node.contractId, functionName: node.functionName },
        ),
      );
    } else if (node.contractId === assetContractId) {
      // On the intent's asset contract, only transfer/transfer_from to an allowed recipient is explainable.
      if (SEP41_TRANSFER_FNS.has(fnLower)) {
        validateTokenTransferNode(node);
      } else {
        findings.push(
          intentViolation(
            'Unexplained call on asset contract',
            `Node ${node.path} calls ${node.functionName ?? 'unknown'}() on asset ${node.contractId}, which cannot be explained by a spend intent.`,
            { nodePath: node.path, contractId: node.contractId, functionName: node.functionName },
          ),
        );
      }
    } else if (node.depth === 0 && allowedContracts.has(node.contractId)) {
      // Depth 0 on an explicitly allowlisted contract is permitted; its effects are verified via
      // all sub-invocations and simulated events rather than trusting its function name.
    } else if (!allowedContracts.has(node.contractId)) {
      findings.push(
        intentViolation(
          'Unknown contract in authorization tree',
          `Node ${node.path} authorizes ${node.contractId}.${node.functionName ?? 'unknown'}(), which is not in intent.contracts.`,
          { nodePath: node.path, contractId: node.contractId, functionName: node.functionName },
        ),
      );
    } else {
      // Depth >= 1 on a non-asset contract cannot be explained by a spend intent.
      findings.push(
        intentViolation(
          'Unexplained nested contract call',
          `Node ${node.path} makes a nested call to ${node.contractId}.${node.functionName ?? 'unknown'}() at depth ${node.depth}, which cannot be explained by the spend intent.`,
          { nodePath: node.path, contractId: node.contractId, functionName: node.functionName },
        ),
      );
    }

    for (const sub of node.subInvocations) {
      visitNode(sub);
    }
  }

  for (const entry of authEntries) {
    visitNode(entry.rootInvocation);
  }

  const totalDeclaredOutflow = authOutflow + classicOutflow;
  if (totalDeclaredOutflow > intent.maxSpend) {
    findings.push(
      intentViolation(
        'Authorized outflow exceeds intent.maxSpend',
        `Total authorized spend (${totalDeclaredOutflow.toString()}) exceeds maxSpend (${intent.maxSpend.toString()}).`,
      ),
    );
  }

  // 4. Every simulated contract event: catch approvals, burns, extra outflows, wrong assets/recipients,
  //    pre-existing allowance drains, and events emitted by non-allowlisted contracts.
  let simOutflow = 0n;

  for (const ev of diagnosticEvents) {
    if (!ev.inSuccessfulContractCall || ev.type !== 'contract') continue;
    if (
      ev.contractId &&
      ev.contractId !== assetContractId &&
      !allowedContracts.has(ev.contractId)
    ) {
      findings.push(
        intentViolation(
          'Simulated event from unknown contract',
          `Contract ${ev.contractId} emitted a simulated event, but it is not in intent.contracts or intent.asset.`,
          { contractId: ev.contractId },
        ),
      );
    }
  }

  for (const flow of eventFlows) {
    if (flow.kind === 'approve') {
      findings.push(
        intentViolation(
          'Simulated token approval forbidden by intent',
          `Simulation emitted an approve event on ${flow.contractId} for spender ${flow.spender ?? 'unknown'}.`,
          { contractId: flow.contractId, functionName: 'approve' },
        ),
      );
      continue;
    }

    if (flow.kind === 'burn') {
      findings.push(
        intentViolation(
          'Simulated token burn forbidden by intent',
          `Simulation emitted a burn event of ${flow.amount} on ${flow.contractId}.`,
          { contractId: flow.contractId, functionName: 'burn' },
        ),
      );
      continue;
    }

    if (flow.kind === 'transfer') {
      const fromControlled = flow.from ? controlledAddresses.has(flow.from) : false;
      const toControlled = flow.to ? controlledAddresses.has(flow.to) : false;

      // Ignore inflows back to the signer unless something leaves the signer.
      if (!fromControlled && toControlled) continue;

      if (flow.contractId !== assetContractId) {
        findings.push(
          intentViolation(
            'Simulated outflow in unapproved asset',
            `Simulation transferred ${flow.amount} of asset ${flow.contractId}, but intent only allows ${assetContractId}.`,
            { contractId: flow.contractId, functionName: 'transfer' },
          ),
        );
      }

      if (!flow.to || !allowedRecipients.has(flow.to)) {
        findings.push(
          intentViolation(
            'Simulated transfer to unknown recipient',
            `Simulation transferred ${flow.amount} to ${flow.to ?? 'unknown'}, which is not in intent.recipients.`,
            { contractId: flow.contractId, functionName: 'transfer' },
          ),
        );
      }

      const amt = parseBigIntSafe(flow.amount);
      if (amt === null || amt < 0n) {
        findings.push(
          intentViolation(
            'Unparseable simulated transfer amount',
            `Simulation emitted an invalid transfer amount '${flow.amount}'.`,
            { contractId: flow.contractId, functionName: 'transfer' },
          ),
        );
      } else if (fromControlled) {
        simOutflow += amt;
      }
    }
  }

  if (simOutflow > intent.maxSpend) {
    findings.push(
      intentViolation(
        'Simulated outflow exceeds intent.maxSpend',
        `Simulated token outflow (${simOutflow.toString()}) exceeds maxSpend (${intent.maxSpend.toString()}).`,
      ),
    );
  }

  // Catch drains via pre-existing allowances where simulation debits more than the inspected auth tree.
  if (simOutflow > authOutflow) {
    findings.push(
      intentViolation(
        'Simulated outflow exceeds authorized transfers',
        `Simulation debited ${simOutflow.toString()} units, exceeding authorized transfer total (${authOutflow.toString()}).`,
      ),
    );
  }

  return findings;
}

function normalizeDelegateSignature(
  delegate: xdr.SorobanDelegateSignature,
): xdr.SorobanDelegateSignature {
  return new xdr.SorobanDelegateSignature({
    address: delegate.address,
    signature: xdr.ScVal.scvVoid(),
    nestedDelegates: delegate.nestedDelegates.map(normalizeDelegateSignature),
  });
}

function normalizeAddressCredentials(
  creds: xdr.SorobanAddressCredentials,
): xdr.SorobanAddressCredentials {
  return new xdr.SorobanAddressCredentials({
    address: creds.address,
    nonce: creds.nonce,
    signatureExpirationLedger: creds.signatureExpirationLedger,
    signature: xdr.ScVal.scvVoid(),
  });
}

function normalizeAuthEntryForComparison(
  entry: xdr.SorobanAuthorizationEntry,
): xdr.SorobanAuthorizationEntry {
  const creds = entry.credentials;
  let normalizedCreds: xdr.SorobanCredentials;
  if (creds.type === 'sorobanCredentialsSourceAccount') {
    normalizedCreds = creds;
  } else if (creds.type === 'sorobanCredentialsAddress') {
    normalizedCreds = xdr.SorobanCredentials.sorobanCredentialsAddress(
      normalizeAddressCredentials(creds.address),
    );
  } else if (creds.type === 'sorobanCredentialsAddressV2') {
    normalizedCreds = xdr.SorobanCredentials.sorobanCredentialsAddressV2(
      normalizeAddressCredentials(creds.addressV2),
    );
  } else if (creds.type === 'sorobanCredentialsAddressWithDelegates') {
    normalizedCreds = xdr.SorobanCredentials.sorobanCredentialsAddressWithDelegates(
      new xdr.SorobanAddressCredentialsWithDelegates({
        addressCredentials: normalizeAddressCredentials(
          creds.addressWithDelegates.addressCredentials,
        ),
        delegates: creds.addressWithDelegates.delegates.map(normalizeDelegateSignature),
      }),
    );
  } else {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Unsupported Soroban credential variant in authorization entry.',
    ]);
  }
  return new xdr.SorobanAuthorizationEntry({
    credentials: normalizedCreds,
    rootInvocation: entry.rootInvocation,
  });
}

// Serializes the inner unsigned transaction payload while stripping only Soroban
// address-credential signatures, so every other byte (classic ops, memo, fees,
// timeBounds/cond, op.source, sorobanData, nonces, expiration ledgers) is pinned.
function canonicalUnsignedTxPayloadXdr(envelopeXdr: string): string {
  const env = xdr.TransactionEnvelope.fromXDR(envelopeXdr, 'base64');
  if (env.type === 'envelopeTypeTxV0') {
    return `v0:${env.v0.tx.toXDR('base64')}`;
  }
  if (env.type !== 'envelopeTypeTx') {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signer returned a non-Transaction envelope instead of the inspected Transaction.',
    ]);
  }
  const inner = env.v1.tx;
  const operations = inner.operations.map((op) => {
    if (op.body.type !== 'invokeHostFunction') {
      return op;
    }
    const ihf = op.body.invokeHostFunctionOp;
    return new xdr.Operation({
      sourceAccount: op.sourceAccount,
      body: xdr.OperationBody.invokeHostFunction(
        new xdr.InvokeHostFunctionOp({
          hostFunction: ihf.hostFunction,
          auth: ihf.auth.map(normalizeAuthEntryForComparison),
        }),
      ),
    });
  });
  return `v1:${new xdr.Transaction({
    sourceAccount: inner.sourceAccount,
    fee: inner.fee,
    seqNum: inner.seqNum,
    cond: inner.cond,
    memo: inner.memo,
    operations,
    ext: inner.ext,
  }).toXDR('base64')}`;
}

function hasAddressCredentials(entries: xdr.SorobanAuthorizationEntry[]): boolean {
  return entries.some((entry) => entry.credentials.type !== 'sorobanCredentialsSourceAccount');
}

function txHashHex(tx: Transaction): string {
  const bytes = tx.hash();
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

function parseSignerReturnedXdr(xdrStr: string, networkPassphrase: string): Transaction {
  let parsed: Transaction | FeeBumpTransaction;
  try {
    parsed = TransactionBuilder.fromXDR(xdrStr, networkPassphrase);
  } catch (err) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      `Signer returned invalid transaction XDR: ${formatUnknownError(err)}`,
    ]);
  }
  if (parsed instanceof FeeBumpTransaction) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signer returned a FeeBumpTransaction instead of the inspected Transaction.',
    ]);
  }
  return parsed;
}

async function invokeSigner(
  signer: GuardedSigner,
  assembledXdr: string,
  networkPassphrase: string,
): Promise<Transaction> {
  if (typeof signer === 'function') {
    const clonedForSigner = TransactionBuilder.fromXDR(
      assembledXdr,
      networkPassphrase,
    ) as Transaction;
    const out = await signer(clonedForSigner);
    if (typeof out === 'string') {
      return parseSignerReturnedXdr(out, networkPassphrase);
    }
    if (!(out instanceof Transaction)) {
      throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
        'Signer did not return a Stellar Transaction instance.',
      ]);
    }
    return out;
  }

  if ('signTransaction' in signer && typeof signer.signTransaction === 'function') {
    const signedXdr = await signer.signTransaction(assembledXdr, { networkPassphrase });
    return parseSignerReturnedXdr(signedXdr, networkPassphrase);
  }

  // Stellar Keypair-compatible signer.
  const cloned = TransactionBuilder.fromXDR(assembledXdr, networkPassphrase) as Transaction;
  cloned.sign(signer as Parameters<Transaction['sign']>[0]);
  return cloned;
}

function assertSignedMatchesInspected(
  signedTx: Transaction,
  signedXdr: string,
  expectedNetworkPassphrase: string,
  inspectedCanonicalPayloadXdr: string,
  inspectedHashHex: string,
  requireExactHash: boolean,
  inspectedHostFnsXdr: string[],
  inspectedEntries: xdr.SorobanAuthorizationEntry[],
): void {
  if (signedTx.networkPassphrase !== expectedNetworkPassphrase) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signed transaction network passphrase differs from the inspected transaction.',
    ]);
  }

  if (canonicalUnsignedTxPayloadXdr(signedXdr) !== inspectedCanonicalPayloadXdr) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signed transaction differs from the inspected transaction.',
    ]);
  }

  if (requireExactHash && txHashHex(signedTx) !== inspectedHashHex) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signed transaction hash differs from the inspected transaction.',
    ]);
  }

  const signedHostFns = extractHostFunctionXdrs(signedTx);
  if (
    signedHostFns.length !== inspectedHostFnsXdr.length ||
    signedHostFns.some((h, i) => h !== inspectedHostFnsXdr[i])
  ) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signed transaction host functions differ from the inspected transaction.',
    ]);
  }

  const signedEntries = extractRawAuthEntries(signedTx);
  if (signedEntries.length !== inspectedEntries.length) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      `Signed transaction has ${signedEntries.length} auth entries, expected ${inspectedEntries.length}.`,
    ]);
  }

  for (let i = 0; i < inspectedEntries.length; i++) {
    const before = normalizeAuthEntryForComparison(inspectedEntries[i]!);
    const after = normalizeAuthEntryForComparison(signedEntries[i]!);
    if (before.toXDR('base64') !== after.toXDR('base64')) {
      throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
        `Authorization entry #${i} changed between inspection and signing.`,
      ]);
    }
  }
}

/**
 * Simulates, inspects against policy and explicit spend intent, and signs ONLY
 * the exact inspected transaction and authorization entries. Fails closed on
 * any parse, simulation, intent, policy, or post-sign swap error.
 */
export async function guardedSign(
  tx: Transaction | string,
  intent: SigningIntent,
  signer: GuardedSigner,
  policyInput?: PolicyProfileName | Partial<PolicyConfig>,
  options: GuardedSignOptions = {},
): Promise<GuardedSignResult> {
  const policy = resolvePolicy(policyInput);

  // 1. Parse transaction (fail closed; never call signer on error).
  let rawTx: Transaction;
  let network: NetworkName;
  try {
    if (typeof tx === 'string') {
      network = options.network ?? 'testnet';
      const parsed = TransactionBuilder.fromXDR(tx, NETWORK_PASSPHRASES[network]);
      if (parsed instanceof FeeBumpTransaction) {
        throw new GuardedSignBlockedError('PARSE_ERROR', [
          'FeeBumpTransaction is not supported by guardedSign.',
        ]);
      }
      rawTx = parsed;
    } else if (tx instanceof Transaction) {
      rawTx = tx;
      network = options.network ?? detectNetworkFromTx(tx);
    } else {
      throw new Error('Expected a Stellar Transaction or base64 XDR string.');
    }
  } catch (err) {
    if (err instanceof GuardedSignBlockedError) throw err;
    throw new GuardedSignBlockedError('PARSE_ERROR', [formatUnknownError(err)]);
  }

  const networkPassphrase = NETWORK_PASSPHRASES[network];
  const rpcUrl = options.rpcUrl ?? DEFAULT_RPC_URLS[network];
  const isSoroban = hasInvokeHostFunction(rawTx);

  // 2. Simulate ONCE (for Soroban transactions) and fail closed on any error.
  let assembledTx: Transaction = rawTx;
  let simulation: SimulationSummary | undefined;
  let diagnosticEvents: rpc.DiagnosticEventInfo[] = [];
  let eventFlows: AssetFlow[] = [];

  if (isSoroban) {
    let sim: rpc.Api.SimulateTransactionResponse;
    try {
      sim = options.simulate
        ? await options.simulate(rawTx)
        : await new rpc.Server(rpcUrl).simulateTransaction(rawTx);
    } catch (err) {
      throw new GuardedSignBlockedError('SIMULATION_ERROR', [formatUnknownError(err)]);
    }

    if (rpc.Api.isSimulationError(sim)) {
      const failSummary: SimulationSummary = {
        rpcUrl,
        latestLedger: sim.latestLedger,
        succeeded: false,
        error: sim.error,
        eventCount: sim.events?.length ?? 0,
      };
      throw new GuardedSignBlockedError('SIMULATION_ERROR', [sim.error], {
        network,
        policy: policy.name,
        verdict: 'BLOCK',
        riskScore: 45,
        sourceAccount: rawTx.source,
        feeStroops: rawTx.fee,
        isFeeBump: false,
        hostCalls: [],
        classicOps: [],
        authEntries: [],
        assetFlows: [],
        findings: [
          {
            ruleId: 'R10_UNSIMULATED_BLIND_CALL',
            severity: 'DANGER',
            title: 'RPC simulation failed',
            explanation: sim.error,
          },
        ],
        humanSummary: [`Simulation failed: ${sim.error}`],
        simulation: failSummary,
      });
    }

    try {
      diagnosticEvents = rpc.inspectDiagnosticEvents(sim);
      for (const ev of diagnosticEvents) {
        const flow = diagnosticEventToAssetFlow(ev);
        if (flow) eventFlows.push(flow);
      }
    } catch (err) {
      throw new GuardedSignBlockedError('SIMULATION_ERROR', [
        `Failed to decode simulation events: ${formatUnknownError(err)}`,
      ]);
    }

    // Assemble once from this exact simulation — never re-simulate later.
    try {
      assembledTx = rpc.assembleTransaction(rawTx, sim).build();
    } catch (err) {
      throw new GuardedSignBlockedError('SIMULATION_ERROR', [
        `Failed to assemble simulated transaction: ${formatUnknownError(err)}`,
      ]);
    }

    // Reject pre-stuffed rawTx auth entries that do not match the simulation result.
    const rawPreAuths = extractRawAuthEntries(rawTx);
    const simAuths = sim.result?.auth ?? [];
    if (rawPreAuths.length > 0 && simAuths.length > 0) {
      const mismatch =
        rawPreAuths.length !== simAuths.length ||
        rawPreAuths.some(
          (a, i) => a.rootInvocation.toXDR('base64') !== simAuths[i]!.rootInvocation.toXDR('base64'),
        );
      if (mismatch) {
        throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
          'Pre-populated auth entries in the transaction do not match simulation auth entries.',
        ]);
      }
    }

    simulation = {
      rpcUrl,
      latestLedger: sim.latestLedger,
      succeeded: true,
      minResourceFeeStroops: sim.minResourceFee,
      stateChangeCount: sim.stateChanges?.length,
      eventCount: diagnosticEvents.length,
    };
  }

  // 3. Snapshot exact assembled payload and auth entries, then decode.
  const assembledXdr = assembledTx.toXDR();
  const inspectedCanonicalPayloadXdr = canonicalUnsignedTxPayloadXdr(assembledXdr);
  const inspectedHashHex = txHashHex(assembledTx);
  const inspectedRawEntries = extractRawAuthEntries(assembledTx);
  const requireExactHash = !isSoroban || !hasAddressCredentials(inspectedRawEntries);
  const inspectedAuthEntriesXdr = inspectedRawEntries.map((e) => e.toXDR('base64'));
  const inspectedHostFnsXdr = extractHostFunctionXdrs(assembledTx);

  const decoded = decodeTransactionEnvelope(assembledXdr, network);
  const authEntries = inspectedRawEntries.map((entry, idx) => decodeAuthEntry(entry, idx));
  const authFlows = extractAssetFlowsFromAuthTree(authEntries);
  const assetFlows = [...eventFlows, ...authFlows];

  // 4. Evaluate intent (default-deny, no function-name heuristics) + policy rules.
  const intentFindings = evaluateIntent({
    intent,
    network,
    sourceAccount: decoded.sourceAccount,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries,
    eventFlows,
    diagnosticEvents,
  });

  const policyEval = evaluateRules({
    policy,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries,
    assetFlows,
    feeStroops: decoded.feeStroops,
    simulation,
  });

  // Drop function-name heuristic findings when intent enforcement is active so
  // non-hint method names are allowed iff they satisfy intent, while all structural
  // policy rules (R02-R05, R07-R10, and R06 per-tx cap) remain enforced.
  const structuralPolicyFindings = policyEval.findings.filter(
    (f) =>
      f.ruleId !== 'R01_HIDDEN_NESTED_TRANSFER' &&
      !(f.ruleId === 'R06_SIMULATED_OUTFLOW_MISMATCH' && f.title === 'Unexpected simulated token outflow'),
  );

  const combinedFindings = [...intentFindings, ...structuralPolicyFindings];
  let riskScore = 0;
  let hasDanger = false;
  let hasWarn = false;
  for (const f of combinedFindings) {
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
  const verdict = hasDanger ? 'BLOCK' : hasWarn ? 'REVIEW' : 'ALLOW';

  const baseReport: Omit<InspectionReport, 'humanSummary'> = {
    network,
    policy: policy.name,
    verdict,
    riskScore,
    sourceAccount: decoded.sourceAccount,
    feeStroops: decoded.feeStroops,
    isFeeBump: false,
    hostCalls: decoded.hostCalls,
    classicOps: decoded.classicOps,
    authEntries,
    assetFlows,
    findings: combinedFindings,
    simulation,
  };
  const report: InspectionReport = {
    ...baseReport,
    humanSummary: buildHumanSummary(baseReport),
  };

  if (verdict === 'BLOCK' || (verdict === 'REVIEW' && !options.allowReview)) {
    const code: GuardedSignBlockCode =
      intentFindings.length > 0 ? 'INTENT_VIOLATION' : 'POLICY_BLOCKED';
    const reasons = combinedFindings.map((f) => `${f.ruleId}: ${f.title}`);
    throw new GuardedSignBlockedError(code, reasons, report);
  }

  // 5. Sign ONLY the exact inspected assembled transaction (never re-simulate).
  const signedTx = await invokeSigner(signer, assembledXdr, networkPassphrase);
  if (signedTx.networkPassphrase !== networkPassphrase) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      'Signed transaction network passphrase differs from the inspected transaction.',
    ]);
  }
  let signedXdr: string;
  try {
    signedXdr = signedTx.toXDR();
  } catch (err) {
    throw new GuardedSignBlockedError('AUTH_SWAP_DETECTED', [
      `Signer returned a Transaction that failed XDR serialization: ${formatUnknownError(err)}`,
    ]);
  }
  const canonicalSignedTx = parseSignerReturnedXdr(signedXdr, networkPassphrase);

  // 6. Verify the signer did not swap or tamper with any field of the inspected transaction.
  assertSignedMatchesInspected(
    canonicalSignedTx,
    signedXdr,
    networkPassphrase,
    inspectedCanonicalPayloadXdr,
    inspectedHashHex,
    requireExactHash,
    inspectedHostFnsXdr,
    inspectedRawEntries,
  );

  return {
    signedXdr,
    signedTx: canonicalSignedTx,
    assembledXdr,
    inspectedAuthEntriesXdr,
    report,
  };
}
