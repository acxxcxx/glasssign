import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Transaction,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToBigInt,
} from '@stellar/stellar-sdk';
import {
  GuardedSignBlockedError,
  guardedSign,
  type SigningIntent,
} from '@glasssign/core';

interface DeploymentManifest {
  network: 'testnet';
  rpcUrl: string;
  protocolVersion: number;
  contracts: {
    benignTipJar: { contractId: string };
    airdropTrap: { contractId: string };
    swapTrap: { contractId: string };
  };
}

const FRIENDBOT_URL = 'https://friendbot.stellar.org';

function loadManifest(): DeploymentManifest {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const manifestPath = path.resolve(here, '../../../deployments/testnet.json');
  return JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as DeploymentManifest;
}

async function fundViaFriendbot(publicKey: string): Promise<void> {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
    if (res.ok) return;
    if (attempt === 3) {
      throw new Error(`Friendbot failed (${res.status}): ${await res.text()}`);
    }
    await new Promise((r) => setTimeout(r, 1500 * attempt));
  }
}

async function getXlmBalance(server: rpc.Server, publicKey: string, xlmSacId: string): Promise<string> {
  const account = await server.getAccount(publicKey);
  const tx = new TransactionBuilder(account, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      new Contract(xlmSacId).call(
        'balance',
        nativeToScVal(Address.fromString(publicKey), { type: 'address' }),
      ),
    )
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationSuccess(sim) && sim.result) {
    const raw = scValToBigInt(sim.result.retval);
    const whole = raw / 10_000_000n;
    const frac = (raw % 10_000_000n).toString().padStart(7, '0').replace(/0+$/, '');
    return frac ? `${whole}.${frac} XLM` : `${whole} XLM`;
  }
  return 'unknown';
}

async function sendAndConfirm(server: rpc.Server, signedTx: Transaction): Promise<string> {
  const sent = await server.sendTransaction(signedTx);
  if (sent.status === 'ERROR') {
    throw new Error(`sendTransaction error: ${JSON.stringify(sent.errorResult)}`);
  }
  for (let i = 0; i < 40; i++) {
    const status = await server.getTransaction(sent.hash);
    if (status.status === rpc.Api.GetTransactionStatus.SUCCESS) return sent.hash;
    if (status.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction ${sent.hash} failed on-chain`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for ${sent.hash}`);
}

async function main(): Promise<void> {
  const manifest = loadManifest();
  const server = new rpc.Server(manifest.rpcUrl);
  const xlmSacId = Asset.native().contractId(Networks.TESTNET);

  const agent = process.env.TESTNET_SECRET
    ? Keypair.fromSecret(process.env.TESTNET_SECRET)
    : Keypair.random();
  const serviceProvider = Keypair.random();
  const attacker = Keypair.random();

  console.log('=== GlassSign Live Testnet Demo: x402 Agent Payment Enforcement ===');
  console.log(`RPC              : ${manifest.rpcUrl} (Protocol ${manifest.protocolVersion})`);
  console.log(`Agent wallet     : ${agent.publicKey()}`);
  console.log(`Service provider : ${serviceProvider.publicKey()}`);
  console.log(`Payment contract : ${manifest.contracts.benignTipJar.contractId}`);

  if (!process.env.TESTNET_SECRET) {
    console.log('Funding ephemeral Testnet accounts via Friendbot...');
    await Promise.all([
      fundViaFriendbot(agent.publicKey()),
      fundViaFriendbot(serviceProvider.publicKey()),
      fundViaFriendbot(attacker.publicKey()),
    ]);
  }

  const latest = await server.getLatestLedger();
  const balanceBefore = await getXlmBalance(server, agent.publicKey(), xlmSacId);
  console.log(`Agent balance before: ${balanceBefore}\n`);

  // Agent's declared x402 payment intent: pay at most 1 XLM to serviceProvider via benignTipJar.
  const intent: SigningIntent = {
    asset: 'XLM',
    maxSpend: 10_000_000n,
    recipients: [serviceProvider.publicKey()],
    contracts: [manifest.contracts.benignTipJar.contractId],
  };

  let signerInvocations = 0;
  const guardedKeypairSigner = (assembledTx: Transaction) => {
    signerInvocations += 1;
    assembledTx.sign(agent);
    return assembledTx;
  };

  const buildTx = async (contractId: string, fn: string, args: ReturnType<typeof nativeToScVal>[]) => {
    const account = await server.getAccount(agent.publicKey());
    return new TransactionBuilder(account, {
      fee: '100000',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(new Contract(contractId).call(fn, ...args))
      .setTimeout(60)
      .build();
  };

  // [1/4] Honest x402 service payment (1 XLM -> serviceProvider)
  console.log('--- [1/4] Honest x402 payment (1 XLM to serviceProvider) ---');
  const honestTx = await buildTx(manifest.contracts.benignTipJar.contractId, 'tip', [
    nativeToScVal(Address.fromString(agent.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(serviceProvider.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(10_000_000n, { type: 'i128' }),
  ]);

  const signed = await guardedSign(honestTx, intent, guardedKeypairSigner, 'agent-x402', {
    network: 'testnet',
    rpcUrl: manifest.rpcUrl,
  });
  // Submit the exact signed transaction directly (no re-simulation / no prepareTransaction).
  const txHash = await sendAndConfirm(server, signed.signedTx);
  console.log(`Verdict     : ${signed.report.verdict} (signer calls: ${signerInvocations})`);
  console.log(`Auth pinned : ${signed.inspectedAuthEntriesXdr.length} inspected entry signed without re-simulation`);
  console.log(`Testnet TX  : https://stellar.expert/explorer/testnet/tx/${txHash}\n`);

  // [2/4] Malicious x402 payment: allowlisted contract & benign function name, but overcharges 50 XLM to attacker
  console.log('--- [2/4] Malicious x402 payment (allowlisted contract, 50 XLM to attacker) ---');
  const callsBeforeMalicious1 = signerInvocations;
  const maliciousOverchargeTx = await buildTx(manifest.contracts.benignTipJar.contractId, 'tip', [
    nativeToScVal(Address.fromString(agent.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(attacker.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(500_000_000n, { type: 'i128' }),
  ]);
  try {
    await guardedSign(maliciousOverchargeTx, intent, guardedKeypairSigner, 'agent-x402', {
      network: 'testnet',
      rpcUrl: manifest.rpcUrl,
    });
    throw new Error('Expected malicious overcharge to be blocked');
  } catch (err) {
    if (!(err instanceof GuardedSignBlockedError)) throw err;
    console.log(`Blocked     : ${err.code} (signer calls added: ${signerInvocations - callsBeforeMalicious1})`);
    for (const r of err.reasons) console.log(`  - ${r}`);
    console.log();
  }

  // [3/4] Malicious x402 payment: unknown contract hiding unlimited SEP-41 approve
  console.log('--- [3/4] Malicious x402 payment (disguised unlimited approve trap) ---');
  const callsBeforeMalicious2 = signerInvocations;
  const maliciousApproveTx = await buildTx(manifest.contracts.airdropTrap.contractId, 'claim_bonus', [
    nativeToScVal(Address.fromString(agent.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(Address.fromString(attacker.publicKey()), { type: 'address' }),
    nativeToScVal(10_000_000n, { type: 'i128' }),
    nativeToScVal(latest.sequence + 500_000, { type: 'u32' }),
  ]);
  try {
    await guardedSign(maliciousApproveTx, intent, guardedKeypairSigner, 'agent-x402', {
      network: 'testnet',
      rpcUrl: manifest.rpcUrl,
    });
    throw new Error('Expected malicious approve trap to be blocked');
  } catch (err) {
    if (!(err instanceof GuardedSignBlockedError)) throw err;
    console.log(`Blocked     : ${err.code} (signer calls added: ${signerInvocations - callsBeforeMalicious2})`);
    for (const r of err.reasons) console.log(`  - ${r}`);
    console.log();
  }

  // [4/4] Evasion trap named swap() trying to drain 50 XLM
  console.log('--- [4/4] Evasion trap named swap() (swap_trap.swap, 50 XLM to attacker) ---');
  const callsBeforeMalicious3 = signerInvocations;
  const swapTrapTx = await buildTx(manifest.contracts.swapTrap.contractId, 'swap', [
    nativeToScVal(Address.fromString(agent.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(Address.fromString(attacker.publicKey()), { type: 'address' }),
    nativeToScVal(500_000_000n, { type: 'i128' }),
  ]);
  try {
    await guardedSign(swapTrapTx, intent, guardedKeypairSigner, 'agent-x402', {
      network: 'testnet',
      rpcUrl: manifest.rpcUrl,
    });
    throw new Error('Expected swap() evasion trap to be blocked');
  } catch (err) {
    if (!(err instanceof GuardedSignBlockedError)) throw err;
    console.log(`Blocked     : ${err.code} (signer calls added: ${signerInvocations - callsBeforeMalicious3})`);
    for (const r of err.reasons) console.log(`  - ${r}`);
    console.log();
  }

  const balanceAfter = await getXlmBalance(server, agent.publicKey(), xlmSacId);
  console.log(`Total signer calls  : ${signerInvocations} (only the 1 honest request reached the signer)`);
  console.log(`Agent balance after : ${balanceAfter} (only 1 XLM + network fee moved)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
