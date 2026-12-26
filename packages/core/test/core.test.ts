import { describe, expect, it } from 'vitest';
import {
  Account,
  Address,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk';
import {
  formatReportText,
  inspectAuthEntriesXdr,
  inspectTransactionXdr,
} from '../src/index.js';

const USER = Keypair.random().publicKey();
const COLLECTOR = Keypair.random().publicKey();
const CONTRACT_A = Address.contract(Buffer.alloc(32, 0xaa)).toString();
const CONTRACT_B = Address.contract(Buffer.alloc(32, 0xbb)).toString();
const TOKEN_SAC = Address.contract(Buffer.alloc(32, 0xcc)).toString();
const I128_MAX = (1n << 127n) - 1n;

function buildContractInvocation(
  contractId: string,
  fnName: string,
  args: xdr.ScVal[],
  subInvocations: xdr.SorobanAuthorizedInvocation[] = [],
): xdr.SorobanAuthorizedInvocation {
  return new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new xdr.InvokeContractArgs({
        contractAddress: Address.fromString(contractId).toScAddress(),
        functionName: fnName,
        args,
      }),
    ),
    subInvocations,
  });
}

function buildAuthEntryBase64(
  rootInvocation: xdr.SorobanAuthorizedInvocation,
  opts?: { signer?: string; expirationLedger?: number },
): string {
  const credentials = opts?.signer
    ? xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: Address.fromString(opts.signer).toScAddress(),
          nonce: 42n,
          signatureExpirationLedger: opts.expirationLedger ?? 1000,
          signature: xdr.ScVal.scvVoid(),
        }),
      )
    : xdr.SorobanCredentials.sorobanCredentialsSourceAccount();

  const entry = new xdr.SorobanAuthorizationEntry({
    credentials,
    rootInvocation,
  });
  return entry.toXDR('base64');
}

describe('@glasssign/core clear-signing firewall', () => {
  it('ALLOWs a benign single-hop tip_jar transfer matching root arguments', () => {
    const sub = buildContractInvocation(TOKEN_SAC, 'transfer', [
      nativeToScVal(Address.fromString(USER), { type: 'address' }),
      nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
      nativeToScVal(50_000_000n, { type: 'i128' }),
    ]);
    const root = buildContractInvocation(
      CONTRACT_A,
      'tip',
      [
        nativeToScVal(Address.fromString(USER), { type: 'address' }),
        nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
        nativeToScVal(Address.fromString(TOKEN_SAC), { type: 'address' }),
        nativeToScVal(50_000_000n, { type: 'i128' }),
      ],
      [sub],
    );

    const report = inspectAuthEntriesXdr([buildAuthEntryBase64(root)], {
      currentLedger: 1000,
      policy: 'strict-user',
    });

    expect(report.verdict).toBe('ALLOW');
    expect(report.riskScore).toBe(0);
    expect(report.findings).toHaveLength(0);
    expect(report.assetFlows).toHaveLength(1);
    expect(report.assetFlows[0]?.kind).toBe('transfer');
    expect(formatReportText(report)).toContain('Verdict : ALLOW');
  });

  it('BLOCKs hidden unlimited SEP-41 approve + excessive expiration inside claim_bonus', () => {
    const sub = buildContractInvocation(TOKEN_SAC, 'approve', [
      nativeToScVal(Address.fromString(USER), { type: 'address' }),
      nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
      nativeToScVal(I128_MAX, { type: 'i128' }),
      nativeToScVal(600_000, { type: 'u32' }),
    ]);
    const root = buildContractInvocation(
      CONTRACT_A,
      'claim_bonus',
      [
        nativeToScVal(Address.fromString(USER), { type: 'address' }),
        nativeToScVal(Address.fromString(TOKEN_SAC), { type: 'address' }),
        nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
        nativeToScVal(10_000_000n, { type: 'i128' }),
        nativeToScVal(600_000, { type: 'u32' }),
      ],
      [sub],
    );

    const report = inspectAuthEntriesXdr([buildAuthEntryBase64(root)], {
      currentLedger: 100_000,
      policy: 'strict-user',
    });

    expect(report.verdict).toBe('BLOCK');
    const ruleIds = report.findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('R02_UNLIMITED_APPROVAL');
    expect(ruleIds).toContain('R03_EXCESSIVE_EXPIRATION');
  });

  it('BLOCKs hidden nested transfer inside deceptive claim_instant', () => {
    const sub = buildContractInvocation(TOKEN_SAC, 'transfer', [
      nativeToScVal(Address.fromString(USER), { type: 'address' }),
      nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
      nativeToScVal(900_000_000n, { type: 'i128' }),
    ]);
    const root = buildContractInvocation(
      CONTRACT_A,
      'claim_instant',
      [
        nativeToScVal(Address.fromString(USER), { type: 'address' }),
        nativeToScVal(Address.fromString(TOKEN_SAC), { type: 'address' }),
      ],
      [sub],
    );

    const report = inspectAuthEntriesXdr([buildAuthEntryBase64(root)], {
      currentLedger: 1000,
    });

    expect(report.verdict).toBe('BLOCK');
    expect(report.findings.some((f) => f.ruleId === 'R01_HIDDEN_NESTED_TRANSFER')).toBe(true);
  });

  it('BLOCKs hidden nested smart-account signer and context-rule takeover', () => {
    const subRule = buildContractInvocation(CONTRACT_B, 'add_context_rule', [
      nativeToScVal(Address.fromString(USER), { type: 'address' }),
      nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
      nativeToScVal('admin', { type: 'symbol' }),
    ]);
    const subSigner = buildContractInvocation(CONTRACT_B, 'add_signer', [
      nativeToScVal(Address.fromString(USER), { type: 'address' }),
      nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
    ]);
    const root = buildContractInvocation(
      CONTRACT_A,
      'sync_profile',
      [nativeToScVal(Address.fromString(USER), { type: 'address' })],
      [subRule, subSigner],
    );

    const report = inspectAuthEntriesXdr([buildAuthEntryBase64(root)], {
      currentLedger: 1000,
    });

    expect(report.verdict).toBe('BLOCK');
    const takeoverFindings = report.findings.filter(
      (f) => f.ruleId === 'R04_SMART_ACCOUNT_TAKEOVER',
    );
    expect(takeoverFindings).toHaveLength(2);
  });

  it('distinguishes treasury-multisig root upgrades from hidden nested upgrades', () => {
    const rootUpgrade = buildContractInvocation(CONTRACT_A, 'update_current_contract_wasm', []);
    const treasuryReport = inspectAuthEntriesXdr([buildAuthEntryBase64(rootUpgrade)], {
      policy: 'treasury-multisig',
    });
    expect(treasuryReport.verdict).toBe('ALLOW');

    const nestedUpgrade = buildContractInvocation(CONTRACT_A, 'claim_yield', [], [
      buildContractInvocation(CONTRACT_B, 'update_current_contract_wasm', []),
    ]);
    const nestedReport = inspectAuthEntriesXdr([buildAuthEntryBase64(nestedUpgrade)], {
      policy: 'treasury-multisig',
    });
    expect(nestedReport.verdict).toBe('BLOCK');
    expect(nestedReport.findings.some((f) => f.ruleId === 'R05_CONTRACT_UPGRADE_OR_DEPLOY')).toBe(
      true,
    );
  });

  it('enforces agent-x402 zero-approval and short-expiration rules', () => {
    const smallApprove = buildContractInvocation(TOKEN_SAC, 'approve', [
      nativeToScVal(Address.fromString(USER), { type: 'address' }),
      nativeToScVal(Address.fromString(COLLECTOR), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
      nativeToScVal(1500, { type: 'u32' }),
    ]);
    const entry = buildAuthEntryBase64(smallApprove, {
      signer: USER,
      expirationLedger: 1500,
    });

    const report = inspectAuthEntriesXdr([entry], {
      currentLedger: 1000,
      policy: 'agent-x402',
    });

    expect(report.verdict).toBe('BLOCK');
    expect(report.findings.some((f) => f.ruleId === 'R02_UNLIMITED_APPROVAL')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'R03_EXCESSIVE_EXPIRATION')).toBe(true);
  });

  it('BLOCKs classic accountMerge and SetOptions signer hijacking in transaction envelopes', async () => {
    const tx = new TransactionBuilder(new Account(USER, '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.setOptions({
          masterWeight: 0,
          signer: { ed25519PublicKey: COLLECTOR, weight: 1 },
        }),
      )
      .addOperation(Operation.accountMerge({ destination: COLLECTOR }))
      .setTimeout(30)
      .build();

    const report = await inspectTransactionXdr(tx.toXDR(), {
      network: 'testnet',
      simulate: false,
    });

    expect(report.verdict).toBe('BLOCK');
    const hijackFindings = report.findings.filter(
      (f) => f.ruleId === 'R08_CLASSIC_ACCOUNT_HIJACK',
    );
    expect(hijackFindings).toHaveLength(2);
  });

  it('ALLOWs a normal classic XLM payment', async () => {
    const tx = new TransactionBuilder(new Account(USER, '1'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: COLLECTOR,
          asset: Asset.native(),
          amount: '5',
        }),
      )
      .setTimeout(30)
      .build();

    const report = await inspectTransactionXdr(tx.toXDR(), {
      network: 'testnet',
      simulate: false,
    });

    expect(report.verdict).toBe('ALLOW');
    expect(report.classicOps).toHaveLength(1);
  });
});
