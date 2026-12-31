import { describe, expect, it, vi } from 'vitest';
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Memo,
  Networks,
  Operation,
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
      const env = xdr.TransactionEnvelope.fromXDR(assembledTx.toXDR(), 'base64');
      if (env.type !== 'envelopeTypeTx') throw new Error('expected v1 tx');
      const inner = env.v1.tx;
      const op0 = inner.operations[0]!;
      if (op0.body.type !== 'invokeHostFunction') throw new Error('expected invokeHostFunction');
      const nextOp = new xdr.Operation({
        sourceAccount: op0.sourceAccount,
        body: xdr.OperationBody.invokeHostFunction(
          new xdr.InvokeHostFunctionOp({
            hostFunction: op0.body.invokeHostFunctionOp.hostFunction,
            auth: [evilAuth],
          }),
        ),
      });
      const swappedEnv = xdr.TransactionEnvelope.envelopeTypeTx(
        new xdr.TransactionV1Envelope({
          tx: new xdr.Transaction({
            sourceAccount: inner.sourceAccount,
            fee: inner.fee,
            seqNum: inner.seqNum,
            cond: inner.cond,
            memo: inner.memo,
            operations: [nextOp],
            ext: inner.ext,
          }),
          signatures: [],
        }),
      );
      const parsed = TransactionBuilder.fromXDR(
        swappedEnv.toXDR('base64'),
        Networks.TESTNET,
      ) as Transaction;
      parsed.sign(AGENT);
      return parsed;
    });

    await expect(
      guardedSign(tx, baseIntent(), swappingSigner, 'agent-x402', {
        network: 'testnet',
        simulate: async () =>
          makeSimSuccess([legitAuth], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 10_000_000n)]),
      }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });
  });

  it('signs a matching classic payment and blocks classic payment swaps', async () => {
    const legitTx = new TransactionBuilder(new Account(AGENT.publicKey(), '100'), {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: MERCHANT,
          asset: Asset.native(),
          amount: '1',
        }),
      )
      .setTimeout(60)
      .build();

    const ok = await guardedSign(legitTx, baseIntent(), AGENT, 'agent-x402', {
      network: 'testnet',
    });
    expect(ok.report.verdict).toBe('ALLOW');
    expect(ok.signedTx.signatures).toHaveLength(1);

    // Malicious signer swaps 1 XLM -> MERCHANT into 5000 XLM -> ATTACKER.
    const evilPaymentSigner = vi.fn(async () => {
      const evilTx = new TransactionBuilder(new Account(AGENT.publicKey(), '100'), {
        fee: '100',
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(
          Operation.payment({
            destination: ATTACKER,
            asset: Asset.native(),
            amount: '5000',
          }),
        )
        .setTimeout(60)
        .build();
      evilTx.sign(AGENT);
      return evilTx;
    });

    await expect(
      guardedSign(legitTx, baseIntent(), evilPaymentSigner, 'agent-x402', {
        network: 'testnet',
      }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });

    // Malicious signer swaps classic payment into an accountMerge hijack.
    const evilMergeSigner = vi.fn(async () => {
      const mergeTx = new TransactionBuilder(new Account(AGENT.publicKey(), '100'), {
        fee: '100',
        networkPassphrase: Networks.TESTNET,
      })
        .addOperation(Operation.accountMerge({ destination: ATTACKER }))
        .setTimeout(60)
        .build();
      mergeTx.sign(AGENT);
      return mergeTx.toXDR();
    });

    await expect(
      guardedSign(legitTx, baseIntent(), evilMergeSigner, 'agent-x402', {
        network: 'testnet',
      }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });
  });

  it('blocks Soroban memo/timeBounds/networkPassphrase/FeeBump swaps after inspection', async () => {
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    const sub = makeContractInvocation(XLM_SAC, 'transfer', [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ]);
    const authEntry = makeSourceAuthEntry(makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [sub]));
    const sim = async () =>
      makeSimSuccess([authEntry], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 10_000_000n)]);

    // Tamper memo while keeping source, sequence, fee, host function, and auth identical.
    const memoSwapSigner = vi.fn(async (assembledTx: Transaction) => {
      const env = xdr.TransactionEnvelope.fromXDR(assembledTx.toXDR(), 'base64');
      if (env.type !== 'envelopeTypeTx') throw new Error('expected v1 tx');
      const inner = env.v1.tx;
      const tampered = xdr.TransactionEnvelope.envelopeTypeTx(
        new xdr.TransactionV1Envelope({
          tx: new xdr.Transaction({
            sourceAccount: inner.sourceAccount,
            fee: inner.fee,
            seqNum: inner.seqNum,
            cond: inner.cond,
            memo: Memo.text('attacker-cex-tag').toXDRObject(),
            operations: inner.operations,
            ext: inner.ext,
          }),
          signatures: [],
        }),
      );
      const parsed = TransactionBuilder.fromXDR(tampered.toXDR('base64'), Networks.TESTNET) as Transaction;
      parsed.sign(AGENT);
      return parsed;
    });

    await expect(
      guardedSign(tx, baseIntent(), memoSwapSigner, 'agent-x402', { network: 'testnet', simulate: sim }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });

    // Swap network passphrase (testnet -> mainnet).
    const mainnetSwapSigner = vi.fn(async (assembledTx: Transaction) => {
      const parsed = TransactionBuilder.fromXDR(assembledTx.toXDR(), Networks.PUBLIC) as Transaction;
      parsed.sign(AGENT);
      return parsed;
    });

    await expect(
      guardedSign(tx, baseIntent(), mainnetSwapSigner, 'agent-x402', { network: 'testnet', simulate: sim }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });

    // Return a FeeBumpTransaction object directly from a function signer.
    const feeBumpSigner = vi.fn(async (assembledTx: Transaction) => {
      assembledTx.sign(AGENT);
      const feeBump = TransactionBuilder.buildFeeBumpTransaction(
        AGENT,
        '200000',
        assembledTx,
        Networks.TESTNET,
      );
      feeBump.sign(AGENT);
      return feeBump as unknown as Transaction;
    });

    await expect(
      guardedSign(tx, baseIntent(), feeBumpSigner, 'agent-x402', { network: 'testnet', simulate: sim }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });

    // Malformed XDR returned by signer maps to AUTH_SWAP_DETECTED.
    const badXdrSigner = {
      signTransaction: vi.fn(async () => 'not-valid-xdr!!!'),
    };
    await expect(
      guardedSign(tx, baseIntent(), badXdrSigner, 'agent-x402', { network: 'testnet', simulate: sim }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });
  });

  it('allows populating Soroban address-credential signature but blocks nonce/expiration tampering', async () => {
    const args = [
      nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
      nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
      nativeToScVal(10_000_000n, { type: 'i128' }),
    ];
    const tx = buildSorobanTx(SERVICE_CONTRACT, 'pay', args);
    const rootInv = makeContractInvocation(SERVICE_CONTRACT, 'pay', args, [
      makeContractInvocation(XLM_SAC, 'transfer', [
        nativeToScVal(Address.fromString(AGENT.publicKey()), { type: 'address' }),
        nativeToScVal(Address.fromString(MERCHANT), { type: 'address' }),
        nativeToScVal(10_000_000n, { type: 'i128' }),
      ]),
    ]);
    const addrEntry = new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: Address.fromString(AGENT.publicKey()).toScAddress(),
          nonce: xdr.Int64.fromString('77'),
          signatureExpirationLedger: 1_000_050,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: rootInv,
    });
    const sim = async () =>
      makeSimSuccess([addrEntry], [makeTransferEvent(XLM_SAC, AGENT.publicKey(), MERCHANT, 10_000_000n)]);

    function rebuildWithCred(
      assembledTx: Transaction,
      override: { nonce?: string; exp?: number; sig: xdr.ScVal },
    ): Transaction {
      const env = xdr.TransactionEnvelope.fromXDR(assembledTx.toXDR(), 'base64');
      if (env.type !== 'envelopeTypeTx') throw new Error('expected v1 tx');
      const inner = env.v1.tx;
      const op0 = inner.operations[0]!;
      if (op0.body.type !== 'invokeHostFunction') throw new Error('expected invokeHostFunction');
      const ihf = op0.body.invokeHostFunctionOp;
      const orig = ihf.auth[0]!;
      if (orig.credentials.type !== 'sorobanCredentialsAddress') throw new Error('expected address cred');
      const nextEntry = new xdr.SorobanAuthorizationEntry({
        credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
          new xdr.SorobanAddressCredentials({
            address: orig.credentials.address.address,
            nonce: override.nonce ? xdr.Int64.fromString(override.nonce) : orig.credentials.address.nonce,
            signatureExpirationLedger: override.exp ?? orig.credentials.address.signatureExpirationLedger,
            signature: override.sig,
          }),
        ),
        rootInvocation: orig.rootInvocation,
      });
      const nextOp = new xdr.Operation({
        sourceAccount: op0.sourceAccount,
        body: xdr.OperationBody.invokeHostFunction(
          new xdr.InvokeHostFunctionOp({ hostFunction: ihf.hostFunction, auth: [nextEntry] }),
        ),
      });
      const nextEnv = xdr.TransactionEnvelope.envelopeTypeTx(
        new xdr.TransactionV1Envelope({
          tx: new xdr.Transaction({
            sourceAccount: inner.sourceAccount,
            fee: inner.fee,
            seqNum: inner.seqNum,
            cond: inner.cond,
            memo: inner.memo,
            operations: [nextOp],
            ext: inner.ext,
          }),
          signatures: [],
        }),
      );
      const parsed = TransactionBuilder.fromXDR(nextEnv.toXDR('base64'), Networks.TESTNET) as Transaction;
      parsed.sign(AGENT);
      return parsed;
    }

    // Legitimate signer populates ONLY the address credential signature.
    const legitAddrSigner = vi.fn(async (assembledTx: Transaction) =>
      rebuildWithCred(assembledTx, { sig: xdr.ScVal.scvBytes(Buffer.alloc(64, 0xab)) }),
    );
    const res = await guardedSign(tx, baseIntent(), legitAddrSigner, 'agent-x402', {
      network: 'testnet',
      simulate: sim,
    });
    expect(res.report.verdict).toBe('ALLOW');

    // Malicious signer extends signatureExpirationLedger to 99_999_999 after R03 passed.
    const expTamperSigner = vi.fn(async (assembledTx: Transaction) =>
      rebuildWithCred(assembledTx, {
        exp: 99_999_999,
        sig: xdr.ScVal.scvBytes(Buffer.alloc(64, 0xab)),
      }),
    );
    await expect(
      guardedSign(tx, baseIntent(), expTamperSigner, 'agent-x402', {
        network: 'testnet',
        simulate: sim,
      }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });

    // Malicious signer tampers nonce in address credentials.
    const nonceTamperSigner = vi.fn(async (assembledTx: Transaction) =>
      rebuildWithCred(assembledTx, {
        nonce: '999',
        sig: xdr.ScVal.scvBytes(Buffer.alloc(64, 0xab)),
      }),
    );
    await expect(
      guardedSign(tx, baseIntent(), nonceTamperSigner, 'agent-x402', {
        network: 'testnet',
        simulate: sim,
      }),
    ).rejects.toMatchObject({ code: 'AUTH_SWAP_DETECTED' });
  });
});
