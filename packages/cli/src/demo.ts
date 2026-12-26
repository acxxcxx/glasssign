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
import { formatReportText, guardedSign, inspectTransactionXdr } from '@glasssign/core';

interface DeploymentManifest {
  network: 'testnet';
  rpcUrl: string;
  protocolVersion: number;
  contracts: {
    benignTipJar: { contractId: string; deployTxHash: string };
    airdropTrap: { contractId: string; deployTxHash: string };
    mockSmartAccount: { contractId: string; deployTxHash: string };
    accountHijackDemo: { contractId: string; deployTxHash: string };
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
  const contract = new Contract(xlmSacId);
  const tx = new TransactionBuilder(account, {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call('balance', nativeToScVal(Address.fromString(publicKey), { type: 'address' })))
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

async function sendAndConfirmTx(server: rpc.Server, signedTx: Transaction): Promise<string> {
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

  const user = process.env.TESTNET_SECRET
    ? Keypair.fromSecret(process.env.TESTNET_SECRET)
    : Keypair.random();
  const recipient = Keypair.random();
  const collector = Keypair.random();

  console.log('=== GlassSign Live Stellar Testnet Demo ===');
  console.log(`RPC      : ${manifest.rpcUrl} (Protocol ${manifest.protocolVersion})`);
  console.log(`XLM SAC  : ${xlmSacId}`);
  console.log(`User     : ${user.publicKey()}`);

  if (!process.env.TESTNET_SECRET) {
    console.log('Funding ephemeral demo accounts via Friendbot...');
    await Promise.all([
      fundViaFriendbot(user.publicKey()),
      fundViaFriendbot(recipient.publicKey()),
      fundViaFriendbot(collector.publicKey()),
    ]);
  }

  const latest = await server.getLatestLedger();
  const balanceBefore = await getXlmBalance(server, user.publicKey(), xlmSacId);
  console.log(`Balance before: ${balanceBefore}\n`);

  const buildTx = async (contractId: string, fn: string, args: ReturnType<typeof nativeToScVal>[]) => {
    const account = await server.getAccount(user.publicKey());
    return new TransactionBuilder(account, {
      fee: '100000',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(new Contract(contractId).call(fn, ...args))
      .setTimeout(60)
      .build()
      .toXDR();
  };

  // Scenario 1: Benign tip (1 XLM) signed via guardedSign (no re-simulation between check and sign)
  console.log('--- [1/4] Benign Tip Jar (benign_tip_jar.tip, 1 XLM) ---');
  const benignXdr = await buildTx(manifest.contracts.benignTipJar.contractId, 'tip', [
    nativeToScVal(Address.fromString(user.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(recipient.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(10_000_000n, { type: 'i128' }),
  ]);
  const r1Result = await guardedSign(
    benignXdr,
    {
      asset: 'XLM',
      maxSpend: 10_000_000n,
      recipients: [recipient.publicKey()],
      contracts: [manifest.contracts.benignTipJar.contractId],
    },
    user,
    'strict-user',
    { network: 'testnet', rpcUrl: manifest.rpcUrl },
  );
  console.log(formatReportText(r1Result.report));
  const txHash = await sendAndConfirmTx(server, r1Result.signedTx);
  console.log(`-> Signed & confirmed on Testnet: https://stellar.expert/explorer/testnet/tx/${txHash}\n`);

  // Scenario 2: Hidden unlimited SEP-41 approve trap
  console.log('--- [2/4] Deceptive Airdrop (airdrop_trap.claim_bonus -> hidden approve(i128::MAX)) ---');
  const approveTrapXdr = await buildTx(manifest.contracts.airdropTrap.contractId, 'claim_bonus', [
    nativeToScVal(Address.fromString(user.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(Address.fromString(collector.publicKey()), { type: 'address' }),
    nativeToScVal(10_000_000n, { type: 'i128' }),
    nativeToScVal(latest.sequence + 500_000, { type: 'u32' }),
  ]);
  const r2 = await inspectTransactionXdr(approveTrapXdr, {
    network: 'testnet',
    rpcUrl: manifest.rpcUrl,
    simulate: true,
    policy: 'strict-user',
  });
  console.log(formatReportText(r2));
  console.log(`-> Action: ${r2.verdict === 'BLOCK' ? 'BLOCKED before signing (0 funds exposed)' : 'UNEXPECTED'}\n`);

  // Scenario 3: Hidden nested transfer drain trap
  console.log('--- [3/4] Deceptive Instant Claim (airdrop_trap.claim_instant -> hidden transfer drain) ---');
  const drainTrapXdr = await buildTx(manifest.contracts.airdropTrap.contractId, 'claim_instant', [
    nativeToScVal(Address.fromString(user.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(xlmSacId), { type: 'address' }),
    nativeToScVal(Address.fromString(collector.publicKey()), { type: 'address' }),
    nativeToScVal(500_000_000n, { type: 'i128' }),
  ]);
  const r3 = await inspectTransactionXdr(drainTrapXdr, {
    network: 'testnet',
    rpcUrl: manifest.rpcUrl,
    simulate: true,
    policy: 'strict-user',
  });
  console.log(formatReportText(r3));
  console.log(`-> Action: ${r3.verdict === 'BLOCK' ? 'BLOCKED before signing (50 XLM drain prevented)' : 'UNEXPECTED'}\n`);

  // Scenario 4: Hidden smart-account signer / context-rule takeover
  console.log('--- [4/4] Smart-Account Takeover (account_hijack_demo.sync_profile -> hidden add_context_rule + add_signer) ---');
  const hijackXdr = await buildTx(manifest.contracts.accountHijackDemo.contractId, 'sync_profile', [
    nativeToScVal(Address.fromString(user.publicKey()), { type: 'address' }),
    nativeToScVal(Address.fromString(manifest.contracts.mockSmartAccount.contractId), { type: 'address' }),
    nativeToScVal(Address.fromString(collector.publicKey()), { type: 'address' }),
  ]);
  const r4 = await inspectTransactionXdr(hijackXdr, {
    network: 'testnet',
    rpcUrl: manifest.rpcUrl,
    simulate: true,
    policy: 'strict-user',
  });
  console.log(formatReportText(r4));
  console.log(`-> Action: ${r4.verdict === 'BLOCK' ? 'BLOCKED before signing (smart-account takeover prevented)' : 'UNEXPECTED'}\n`);

  const balanceAfter = await getXlmBalance(server, user.publicKey(), xlmSacId);
  console.log(`Balance after : ${balanceAfter} (only the 1 XLM safe tip + network fee moved)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
