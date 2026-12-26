import { describe, expect, it, vi } from 'vitest';
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Transaction,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  xdr,
} from '@stellar/stellar-sdk';
import {
  GuardedSignBlockedError,
  guardedSign,
  type SigningIntent,
} from '../src/index.js';

const XLM_SAC = Asset.native().contractId(Networks.TESTNET);
const SERVICE_CONTRACT = 'CB64DCGPL5KMGWQVT2OX2QUBCCTGEBMVWQM4OUICQS7ZTWFQLVQL4USV';
const UNKNOWN_CONTRACT = 'CCGFXFPUGJ4M4LJYBQCZJRF2KU6UELKLP34Z33AMLYTZBCU6D4WPWTZ7';
const SMART_ACCOUNT = 'CB5TVCUNTL2OQ3TPHXZD5PB4OHG7OEMNEZQ27HI6UQMQ3B37QL4RNHZI';
const OTHER_TOKEN = 'CDBGR7EZNDYV7XSQFRZTRG225HMKMNTKSWSDMWNJXJFYK6RVYOUOXIBY';

const AGENT = Keypair.random();
const MERCHANT = Keypair.random().publicKey();
const ATTACKER = Keypair.random().publicKey();

function makeContractInvocation(
  contractId: string,
  fnName: string,
  args: xdr.ScVal[],
  subs: xdr.SorobanAuthorizedInvocation[] = [],
): xdr.SorobanAuthorizedInvocation {
  return new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new xdr.InvokeContractArgs({
        contractAddress: Address.fromString(contractId).toScAddress(),
        functionName: fnName,
        args,
      }),
    ),
    subInvocations: subs,
  });
}

function makeSourceAuthEntry(rootInvocation: xdr.SorobanAuthorizedInvocation): xdr.SorobanAuthorizationEntry {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation,
  });
}

function makeTransferEvent(
  contractId: string,
  from: string,
  to: string,
  amount: bigint,
): xdr.DiagnosticEvent {
  return new xdr.DiagnosticEvent({
    inSuccessfulContractCall: true,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: new xdr.Hash(Address.fromString(contractId).toBuffer()),
      type: xdr.ContractEventType.contract,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: [
            xdr.ScVal.scvSymbol('transfer'),
            nativeToScVal(Address.fromString(from), { type: 'address' }),
            nativeToScVal(Address.fromString(to), { type: 'address' }),
          ],
          data: nativeToScVal(amount, { type: 'i128' }),
        }),
      ),
    }),
  });
}

function makeApproveEvent(
  contractId: string,
  from: string,
  spender: string,
  amount: bigint,
  expLedger: number,
): xdr.DiagnosticEvent {
  return new xdr.DiagnosticEvent({
    inSuccessfulContractCall: true,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: new xdr.Hash(Address.fromString(contractId).toBuffer()),
      type: xdr.ContractEventType.contract,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: [
            xdr.ScVal.scvSymbol('approve'),
            nativeToScVal(Address.fromString(from), { type: 'address' }),
            nativeToScVal(Address.fromString(spender), { type: 'address' }),
          ],
          data: xdr.ScVal.scvVec([
            nativeToScVal(amount, { type: 'i128' }),
            nativeToScVal(expLedger, { type: 'u32' }),
          ]),
        }),
      ),
    }),
  });
}

function buildSorobanTx(contractId: string, fnName: string, args: xdr.ScVal[]): Transaction {
  const account = new Account(AGENT.publicKey(), '100');
  return new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(new Contract(contractId).call(fnName, ...args))
    .setTimeout(60)
    .build();
}

function makeSimSuccess(
  auth: xdr.SorobanAuthorizationEntry[],
  events: xdr.DiagnosticEvent[] = [],
  latestLedger = 1_000_000,
): rpc.Api.SimulateTransactionSuccessResponse {
  const txData = new xdr.SorobanTransactionData({
    ext: xdr.SorobanTransactionDataExt.v0(),
    resources: new xdr.SorobanResources({
      footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
      instructions: 100_000,
      diskReadBytes: 0,
      writeBytes: 0,
    }),
    resourceFee: xdr.Int64.fromString('15000'),
  });

  return {
    id: 'sim-1',
    latestLedger,
    events,
    minResourceFee: '15000',
    transactionData: new (class {
      build() {
        return txData;
      }
    })() as unknown as rpc.Api.SimulateTransactionSuccessResponse['transactionData'],
    result: {
      auth,
      retval: xdr.ScVal.scvVoid(),
    },
    _parsed: true,
  };
}

function baseIntent(): SigningIntent {
  return {
    asset: 'XLM',
    maxSpend: 10_000_000n, // 1 XLM
    recipients: [MERCHANT],
    contracts: [SERVICE_CONTRACT],
  };
}

describe('guardedSign enforcement layer', () => {
  it('signs exact inspected auth entries once when intent and policy pass', async () => {
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(Address.fromString(XLM_SAC), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'fulfill_x402', args);

    const transferSub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ]);
    const authEntry = makeSourceAuthEntry(
      makeContractInvocation(SERVICE_CONTRACT, 'fulfill_x402', args, [transferSub]),
    );
    const simFn = vi.fn(async () =>
      makeSimSuccess([authEntry], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 10_000_000n)]),
    );
    const signerSpy = vi.fn(async (assembledTx: Transaction) => {
      assembledTx.sign(AGENT);
      return assembledTx;
    });

    const result = await guardedSign(tx, baseIntent(), signerSpy, 'agent-x402', {
      network: 'testnet',
      simulate: simFn,
    });

    expect(simFn).toHaveBeenCalledTimes(1);
    expect(signerSpy).toHaveBeenCalledTimes(1);
    expect(result.report.verdict).toBe('ALLOW');
    expect(result.inspectedAuthEntriesXdr).toHaveLength(1);
    expect(result.inspectedAuthEntriesXdr[0]).toBe(authEntry.toXDR('base64'));

    // Exact auth entry passed to signer and preserved in signedTx (no swap / re-simulation).
    const passedTx = signerSpy.mock.calls[0]![0];
    const passedOp = passedTx.operations[0]!;
    expect(passedOp.type).toBe('invokeHostFunction');
    if (passedOp.type === 'invokeHostFunction') {
      expect(passedOp.auth?.[0]?.toXDR('base64')).toBe(authEntry.toXDR('base64'));
    }
    expect(result.signedTx.signatures).toHaveLength(1);
  });

  it('evasion test: blocks a trap named swap() that drains funds even on an allowlisted contract', async () => {
    const drainAmount = 500_000_000n; // 50 XLM
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(XLM_SAC), { type: 'address' }),
      nativeToScVal(Address.fromString(ATTACKER), { type: 'address' }),
      nativeToScVal(drainAmount, { type: 'i128' }),
    ];
    // Function is deliberately named "swap" on the allowlisted contract to evade function-name heuristics.
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'swap', args);

    const drainSub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(ATTACKER), { type: 'address' }),
      nativeToScVal(drainAmount, { type: 'i128' }),
    ]);
    const authEntry = makeSourceAuthEntry(
      makeContractInvocation(SERVICE_CONTRACT, 'swap', args, [drainSub]),
    );
    const signerSpy = vi.fn();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'agent-x402', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([authEntry], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), ATTACKER, drainAmount)]),
      }),
    ).rejects.toMatchObject({
      name: 'GuardedSignBlockedError',
      code: 'INTENT_VIOLATION',
    });

    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('evasion test: blocks a trap named swap() that splits extra outflow to an attacker within maxSpend', async () => {
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(5_000_000n, { type: 'i128' }),
    ];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'swap', args);

    const legitSub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(5_000_000n, { type: 'i128' }),
    ]);
    const skimSub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(ATTACKER), { type: 'address' }),
      nativeToScVal(1_000_000n, { type: 'i128' }),
    ]);
    const authEntry = makeSourceAuthEntry(
      makeContractInvocation(SERVICE_CONTRACT, 'swap', args, [legitSub, skimSub]),
    );
    const signerSpy = vi.fn();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'strict-user', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess(
            [authEntry],
            [
              makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 5_000_000n),
              makeTransferEvent(XLM_SAC, AGENT.publicKey(), ATTACKER, 1_000_000n),
            ],
          ),
      }),
    ).rejects.toBeInstanceOf(GuardedSignBlockedError);

    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('blocks extra outflow above maxSpend even to an allowlisted recipient and contract', async () => {
    const overcharge = 10_000_001n; // 1 stroop over 1 XLM maxSpend
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(overcharge, { type: 'i128' }),
    ];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    const sub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(overcharge, { type: 'i128' }),
    ]);
    const authEntry = makeSourceAuthEntry(makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [sub]));
    const signerSpy = vi.fn();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'strict-user', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([authEntry], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, overcharge)]),
      }),
    ).rejects.toMatchObject({ code: 'INTENT_VIOLATION' });

    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('blocks any token approval regardless of amount or recipient', async () => {
    const args = [nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' })];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    const approveSub = makeContractInvocation(XLM_SAC, 'approve', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(1n, { type: 'i128' }),
      nativeToScVal(1_000_010, { type: 'u32' }),
    ]);
    const authEntry = makeSourceAuthEntry(
      makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [approveSub]),
    );
    const signerSpy = vi.fn();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'strict-user', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([authEntry], [makeApproveEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 1n, 1_000_010)]),
      }),
    ).rejects.toMatchObject({ code: 'INTENT_VIOLATION' });

    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('blocks unknown contract and unexplained nested calls', async () => {
    const args = [nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' })];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    const hiddenCall = makeContractInvocation(SMART_ACCOUNT, 'opaque_hook', []);
    const authEntry = makeSourceAuthEntry(
      makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [hiddenCall]),
    );
    const signerSpy = vi.fn();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'strict-user', {
        network: 'testnet',
        simulate: async () => makeSimSuccess([authEntry]),
      }),
    ).rejects.toMatchObject({ code: 'INTENT_VIOLATION' });

    expect(signerSpy).not.toHaveBeenCalled();

    // Even when nested contract is allowlisted, a non-transfer nested call is unexplained by spend intent.
    const nestedSelf = makeContractInvocation(SERVICE_CONTRACT, 'opaque_hook', []);
    const selfAuth = makeSourceAuthEntry(
      makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [nestedSelf]),
    );
    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'strict-user', {
        network: 'testnet',
        simulate: async () => makeSimSuccess([selfAuth]),
      }),
    ).rejects.toMatchObject({ code: 'INTENT_VIOLATION' });

    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('blocks simulated outflow via pre-existing allowance or unapproved asset', async () => {
    const args = [nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' })];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    // Auth tree has NO transfer node, yet simulation emits a transfer event draining XLM!
    const authEntry = makeSourceAuthEntry(makeContractInvocation(SERVICE_CONTRACT, 'pay', args));
    const signerSpy = vi.fn();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'agent-x402', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([authEntry], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 5_000_000n)]),
      }),
    ).rejects.toMatchObject({ code: 'INTENT_VIOLATION' });

    expect(signerSpy).not.toHaveBeenCalled();

    // Unapproved token outflow (OTHER_TOKEN instead of XLM_SAC).
    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'agent-x402', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([authEntry], [makeTransferEvent(OTHER_TOKEN, AGENT.publicKey(), MERCHANT, 100n)]),
      }),
    ).rejects.toMatchObject({ code: 'INTENT_VIOLATION' });

    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('fails closed on parse error and simulation error without calling signer', async () => {
    const signerSpy = vi.fn();

    await expect(
      guardedSign('not-valid-base64-xdr!!!', baseIntent(), signerSpy, 'agent-x402'),
    ).rejects.toMatchObject({ code: 'PARSE_ERROR' });
    expect(signerSpy).not.toHaveBeenCalled();

    const tx = buildSorobanTx(UNKNOWN_CONTRACT, 'claim', []);
    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'agent-x402', {
        network: 'testnet',
        simulate: async () => ({
          id: 'sim-err',
          latestLedger: 1_000_000,
          events: [],
          error: 'HostError: Error(Contract, #1)',
          _parsed: true,
        }),
      }),
    ).rejects.toMatchObject({ code: 'SIMULATION_ERROR' });
    expect(signerSpy).not.toHaveBeenCalled();

    await expect(
      guardedSign(tx, baseIntent(), signerSpy, 'agent-x402', {
        network: 'testnet',
        simulate: async () => {
          throw new Error('RPC connection refused');
        },
      }),
    ).rejects.toMatchObject({ code: 'SIMULATION_ERROR' });
    expect(signerSpy).not.toHaveBeenCalled();
  });

  it('detects and rejects auth entry swaps before or during signing', async () => {
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    const legitSub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ]);
    const legitAuth = makeSourceAuthEntry(makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [legitSub]));

    // A tampered signer swaps the auth entry to drain to ATTACKER after inspection.
    const evilSub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(ATTACKER), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ]);
    const evilAuth = makeSourceAuthEntry(makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [evilSub]));

    const swappingSigner = vi.fn(async (assembledTx: Transaction) => {
      const op = assembledTx.operations[0]!;
      if (op.type === 'invokeHostFunction') {
        op.auth = [evilAuth];
      }
      assembledTx.sign(AGENT);
      return assembledTx;
    });

    await expect(
      guardedSign(tx, baseIntent(), swappingSigner, 'agent-x402', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([legitAuth], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 10_000_000n)]),
      }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });
  });
});
