import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {
  Address,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  hash,
  rpc,
  xdr,
} from '@stellar/stellar-sdk';

const RPC_URL = process.env.STELLAR_RPC_URL ?? 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const TARGET_DIR =
  process.env.CARGO_TARGET_DIR ?? path.join(os.tmpdir(), 'glasssign-cargo-target');
const WASM_DIR = path.join(TARGET_DIR, 'wasm32v1-none', 'release');

const CONTRACTS = [
  { key: 'benignTipJar', file: 'benign_tip_jar.wasm' },
  { key: 'airdropTrap', file: 'airdrop_trap.wasm' },
  { key: 'mockSmartAccount', file: 'mock_smart_account.wasm' },
  { key: 'accountHijackDemo', file: 'account_hijack_demo.wasm' },
  { key: 'swapTrap', file: 'swap_trap.wasm' },
];

function parseOnlyFilter(argv) {
  const idx = argv.indexOf('--only');
  if (idx === -1 || !argv[idx + 1]) return null;
  return new Set(argv[idx + 1].split(',').map((s) => s.trim()).filter(Boolean));
}

async function fundAccount(publicKey) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    throw new Error(`Friendbot failed (${res.status}): ${await res.text()}`);
  }
}

async function submitAndWait(server, tx) {
  const sent = await server.sendTransaction(tx);
  if (sent.status === 'ERROR') {
    throw new Error(`sendTransaction error: ${JSON.stringify(sent.errorResult)}`);
  }
  const txHash = sent.hash;
  for (let i = 0; i < 40; i++) {
    const result = await server.getTransaction(txHash);
    if (result.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return { txHash, result };
    }
    if (result.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction ${txHash} failed on-chain`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out waiting for ${txHash}`);
}

async function deployContract(server, deployer, wasmBytes) {
  // 1. Upload WASM
  let account = await server.getAccount(deployer.publicKey());
  let uploadTx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(Operation.uploadContractWasm({ wasm: wasmBytes }))
    .setTimeout(60)
    .build();
  uploadTx = await server.prepareTransaction(uploadTx);
  uploadTx.sign(deployer);
  const uploadRes = await submitAndWait(server, uploadTx);
  const wasmHash = hash(wasmBytes);

  // 2. Create contract instance
  const salt = crypto.randomBytes(32);
  account = await server.getAccount(deployer.publicKey());
  let createTx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.createCustomContract({
        address: Address.fromString(deployer.publicKey()),
        wasmHash,
        salt,
      }),
    )
    .setTimeout(60)
    .build();
  createTx = await server.prepareTransaction(createTx);
  createTx.sign(deployer);
  const createRes = await submitAndWait(server, createTx);

  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId: hash(Buffer.from(Networks.TESTNET)),
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({
          address: Address.fromString(deployer.publicKey()).toScAddress(),
          salt,
        }),
      ),
    }),
  );
  const contractId = Address.contract(hash(preimage.toXDR())).toString();

  return {
    contractId,
    wasmHash: wasmHash.toString('hex'),
    uploadTxHash: uploadRes.txHash,
    deployTxHash: createRes.txHash,
  };
}

async function main() {
  const server = new rpc.Server(RPC_URL);
  const deployer = process.env.TESTNET_DEPLOYER_SECRET
    ? Keypair.fromSecret(process.env.TESTNET_DEPLOYER_SECRET)
    : Keypair.random();

  console.log(`Deployer: ${deployer.publicKey()}`);
  if (!process.env.TESTNET_DEPLOYER_SECRET) {
    console.log('Funding ephemeral deployer via Friendbot...');
    await fundAccount(deployer.publicKey());
  }

  const only = parseOnlyFilter(process.argv.slice(2));
  const outDir = path.resolve('deployments');
  const outPath = path.join(outDir, 'testnet.json');
  const existing = only && fs.existsSync(outPath) ? JSON.parse(fs.readFileSync(outPath, 'utf8')) : null;

  const versionInfo = await server.getVersionInfo();
  const manifest = existing
    ? {
        ...existing,
        protocolVersion: versionInfo.protocolVersion,
        updatedAt: new Date().toISOString(),
        contracts: { ...existing.contracts },
      }
    : {
        network: 'testnet',
        rpcUrl: RPC_URL,
        protocolVersion: versionInfo.protocolVersion,
        deployedAt: new Date().toISOString(),
        deployer: deployer.publicKey(),
        contracts: {},
      };

  const toDeploy = only ? CONTRACTS.filter((c) => only.has(c.key)) : CONTRACTS;
  if (toDeploy.length === 0) {
    throw new Error(`No contracts matched --only filter`);
  }

  for (const item of toDeploy) {
    const wasmPath = path.join(WASM_DIR, item.file);
    if (!fs.existsSync(wasmPath)) {
      throw new Error(`Missing WASM artifact: ${wasmPath}`);
    }
    const wasmBytes = fs.readFileSync(wasmPath);
    console.log(`Deploying ${item.key} (${wasmBytes.length} bytes)...`);
    const deployed = await deployContract(server, deployer, wasmBytes);
    manifest.contracts[item.key] = deployed;
    console.log(`  contractId: ${deployed.contractId}`);
    console.log(`  deployTx:   https://stellar.expert/explorer/testnet/tx/${deployed.deployTxHash}`);
  }

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  console.log(`Wrote ${outPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
