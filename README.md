# GlassSign

Clear-signing enforcement and transaction inspection for Stellar Soroban (Protocol 30).

**Live Web Inspector & Intent Guard:** https://acxxcxx.github.io/glasssign/ (pure client-side; talks directly to Stellar Testnet RPC, zero keys).

`guardedSign(tx, intent, signer, policy)` simulates a transaction once against Soroban RPC, checks every authorization tree node and simulated event against an explicit spend intent (`{ asset, maxSpend, recipients, contracts }`) without relying on function names, refuses to call the signer on any violation or error, and verifies post-sign that the returned transaction matches the exact inspected canonical payload (classic payments and Protocol 30 Soroban transactions alike).

### Why GlassSign (beyond a passive clear-signing UI)

- **Active pre-sign enforcement for agents & x402 flows:** throws `GuardedSignBlockedError` before invoking the signer on any intent violation, policy block, parse error, or simulation failure.
- **Full post-sign tamper protection:** pins the canonical unsigned transaction payload (classic ops, fees, memo, `timeBounds`/`cond`, `op.source`, `sorobanData`, auth trees, credential types, nonces, expiration ledgers, and delegate structure) and rejects any swap or malformed signer return (`AUTH_SWAP_DETECTED`).
- **Verified end-to-end:** 20 core + 2 CLI + 5 web + 5 Soroban Rust contract tests, plus a live zero-key client-side inspector on Stellar Testnet.

- `packages/core` (`@glasssign/core`): zero-key TypeScript library with `guardedSign` and `inspectTransactionXdr`.
- `packages/cli` (`@glasssign/cli`): CLI inspector (`--xdr`, `--auth`, `--tx-hash`) and live Stellar Testnet demos (`demo:x402`, `demo`).
- `apps/web`: client-side transaction inspector and live `guardedSign` Intent Guard (no backend; talks directly to Soroban RPC).
- `contracts/`: five Soroban Rust contracts (`soroban-sdk 30.1.0`, `wasm32v1-none`) deployed on Stellar Testnet.

**Testnet demo contracts only.** Independent open-source software, not affiliated with, sponsored, or endorsed by the Stellar Development Foundation.

## 10-line integration example

```ts
import { guardedSign } from '@glasssign/core';

const { signedTx } = await guardedSign(
  unsignedTx,
  { asset: 'XLM', maxSpend: 10_000_000n, recipients: [merchant], contracts: [paymentContract] },
  (tx) => { tx.sign(agentKeypair); return tx; },
  'agent-x402',
);
await server.sendTransaction(signedTx); // exact inspected auth entries; no re-simulation
```

If parsing fails, simulation fails, or any auth node / simulated event cannot be explained by `intent` (extra outflow, any `approve`, unknown recipient, unknown contract, or unexplained nested call), `guardedSign` throws `GuardedSignBlockedError` and **never calls `signer`**.

## How to run

Requires Node 20+ and internet access (no Rust toolchain or Stellar CLI needed to run demos or tests).

```sh
npm install
npm run build
npm run demo:x402   # live Testnet x402 agent enforcement demo
npm run demo        # live Testnet 4-scenario trap demo
```

### Live Testnet x402 demo output (`npm run demo:x402`)

```text
--- [1/3] Honest x402 payment (1 XLM to serviceProvider) ---
Verdict     : ALLOW (signer calls: 1)
Auth pinned : 1 inspected entry signed without re-simulation
Testnet TX  : https://stellar.expert/explorer/testnet/tx/af5bd50eb4f75fe058598ba06082c1d8304df2550713a66956b8673c4167897b

--- [2/3] Malicious x402 payment (allowlisted contract, 50 XLM to attacker) ---
Blocked     : INTENT_VIOLATION (signer calls added: 0)
  - R11_INTENT_VIOLATION: Unknown recipient in authorized transfer
  - R11_INTENT_VIOLATION: Authorized outflow exceeds intent.maxSpend
  - R11_INTENT_VIOLATION: Simulated transfer to unknown recipient
  - R11_INTENT_VIOLATION: Simulated outflow exceeds intent.maxSpend

--- [3/3] Malicious x402 payment (disguised unlimited approve trap) ---
Blocked     : INTENT_VIOLATION (signer calls added: 0)
  - R11_INTENT_VIOLATION: Unknown contract in transaction
  - R11_INTENT_VIOLATION: Unknown contract in authorization tree
  - R11_INTENT_VIOLATION: Token approval forbidden by spend intent
  - R11_INTENT_VIOLATION: Simulated token approval forbidden by intent
  - R02_UNLIMITED_APPROVAL: SEP-41 token approval forbidden by policy
  - R03_EXCESSIVE_EXPIRATION: Excessive SEP-41 approval expiration horizon

Total signer calls  : 1 (only the 1 honest request reached the signer)
Agent balance after : 9998.9992265 XLM (only 1 XLM + network fee moved)
```

### Web Inspector & CLI

```sh
npm run web:dev
node packages/cli/dist/index.js inspect --tx-hash af5bd50eb4f75fe058598ba06082c1d8304df2550713a66956b8673c4167897b --network testnet
```

### Tests

```sh
npm run typecheck
npm test
npm run test -w @glasssign/web
cargo test --manifest-path contracts/Cargo.toml --lib
```

## How enforcement works

1. **Single simulation & canonical payload pinning:** `guardedSign` simulates once, assembles the transaction from that exact simulation result, snapshots the canonical unsigned transaction payload (`v0:`/`v1:` — source account, fee, sequence number, `cond`/`timeBounds`, memo, every classic and Soroban operation including `op.source`, `sorobanData`, auth trees, credential types, addresses, nonces, expiration ledgers, and delegate structure, stripping only Soroban address-credential signatures for comparison), and passes a fresh clone to `signer`. It never re-simulates between check and signature. Post-sign, it validates `networkPassphrase`, rejects `FeeBumpTransaction` objects and malformed XDR, re-parses the returned transaction from `signedXdr`, verifies the canonical payload matches byte-for-byte, and enforces an exact `tx.hash()` match whenever no Soroban address credentials are present (`AUTH_SWAP_DETECTED`).
2. **Default-deny intent matching (no function-name trust):** Every classic operation, Soroban host call, auth-tree node (all depths), and simulated contract event is checked against `{ asset, maxSpend, recipients, contracts }`. A trap named `swap()` or `tip()` cannot evade enforcement by using a benign function name.
3. **Fail closed:** Malformed XDR, RPC errors, failed simulations, or pre-stuffed auth mismatches abort immediately without invoking `signer`.
4. **Policy profiles (`strict-user`, `agent-x402`, `treasury-multisig`):** Layered with intent checks to enforce fee ceilings, auth-tree depth limits, expiration horizons, and classic/smart-account protections (`R01`–`R11`).

## What this does not protect against

- **Compromised allowlisted contracts or recipients:** If the caller includes a malicious contract in `intent.contracts` and allows it in `intent.recipients`, or is phished off-chain into putting an attacker address in `intent.recipients`, `guardedSign` permits the transfer because it matches the declared intent.
- **Non-authorized state changes between simulation and ledger inclusion:** Signed `SorobanAuthorizationEntry` items pin the exact authorized sub-invocation tree on-chain, preventing a contract from adding new authorized transfers or approvals at execution time. However, non-authorized state changes inside an allowlisted contract (such as an AMM price moving or a contract branching on ledger timestamp without requiring user auth) can still differ between simulation and inclusion.
- **Non-token side effects inside allowlisted contracts:** Spend intents constrain asset outflows, recipients, approvals, and nested calls; arbitrary contract storage mutations inside an explicitly allowlisted root contract are out of scope.
- **Untrusted RPC endpoints:** A malicious Soroban RPC node could return forged simulation events or stale state. Production wallets and agents should configure `rpcUrl` to a trusted or self-hosted RPC node.
- **Signing outside `guardedSign`:** Enforcement only applies to signing flows routed through `guardedSign`; it cannot guard raw `Keypair.sign()` calls made elsewhere in the application.

## Deployed on Stellar Testnet (Protocol 30)

All contract IDs and deployment transactions are recorded in [`deployments/testnet.json`](deployments/testnet.json).

| Contract | Contract ID | Deploy TX |
|---|---|---|
| `benign-tip-jar` | `CB64DCGPL5KMGWQVT2OX2QUBCCTGEBMVWQM4OUICQS7ZTWFQLVQL4USV` | [771eeb1a…](https://stellar.expert/explorer/testnet/tx/771eeb1afb91116a3abb1ee64d3fa38406e99928ede35069cc372c2c6a9d0e49) |
| `airdrop-trap` | `CCGFXFPUGJ4M4LJYBQCZJRF2KU6UELKLP34Z33AMLYTZBCU6D4WPWTZ7` | [ef1bae6d…](https://stellar.expert/explorer/testnet/tx/ef1bae6ddabcaf4ce2a812116cd75ab1725455d1fddb1b5b5cb54d2361e235a5) |
| `mock-smart-account` | `CB5TVCUNTL2OQ3TPHXZD5PB4OHG7OEMNEZQ27HI6UQMQ3B37QL4RNHZI` | [606b87fc…](https://stellar.expert/explorer/testnet/tx/606b87fcc44c78eb895ad43c5badfb60d88f12f3cd1cede62900bd02768c1436) |
| `account-hijack-demo` | `CDBGR7EZNDYV7XSQFRZTRG225HMKMNTKSWSDMWNJXJFYK6RVYOUOXIBY` | [1a9a49bb…](https://stellar.expert/explorer/testnet/tx/1a9a49bbc02750f00063f7467f850d84c6df6db878929135710b76286bab01a3) |
| `swap-trap` | `CCYRXXPTO4F4FJP42U6XLHLDOXHPXJ7MUQTXAY22GL2ZLMGUJHWVIGQW` | [79c1456b…](https://stellar.expert/explorer/testnet/tx/79c1456b8373e6cb88bf4d5b04802761d003a95e60308cbba327690e0567d7ff) |

### Confirmed live Testnet demo transactions

- **x402 agent payment (`npm run demo:x402`, signed via `guardedSign`):** [06869f00048fa755ba321fc14778a1551bdcb85a4f5ce8e0e4a12f117722a7e5](https://stellar.expert/explorer/testnet/tx/06869f00048fa755ba321fc14778a1551bdcb85a4f5ce8e0e4a12f117722a7e5) (earlier run: [af5bd50e…](https://stellar.expert/explorer/testnet/tx/af5bd50eb4f75fe058598ba06082c1d8304df2550713a66956b8673c4167897b))
- **Benign tip (`npm run demo`):** [e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd](https://stellar.expert/explorer/testnet/tx/e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
