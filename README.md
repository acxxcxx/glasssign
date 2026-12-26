# GlassSign

A clear-signing firewall and live authorization-tree simulator for Stellar Soroban (Protocol 30). Before a wallet or autonomous agent signs a transaction, GlassSign simulates it against Soroban RPC, decodes the full recursive `SorobanAuthorizationEntry` tree (including Protocol 30 `address_v2` and `address_with_delegates` credentials), extracts simulated SEP-41 token events, and evaluates ten deterministic safety rules (`R01`–`R10`) to return `ALLOW`, `REVIEW`, or `BLOCK`.

- `packages/core` (`@glasssign/core`): zero-key TypeScript library that runs identically in browsers, wallets, AI agents, and Node.
- `packages/cli` (`@glasssign/cli`): CLI inspector (`--xdr`, `--auth`, `--tx-hash`) and a one-command live Stellar Testnet demo.
- `apps/web`: pure client-side Web Inspector (no backend server; simulates directly against Stellar RPC).
- `contracts/`: four Soroban Rust contracts (`soroban-sdk 30.1.0`, `wasm32v1-none`) deployed on Stellar Testnet to demonstrate benign transfers and three blind-signing traps.

**Testnet demo contracts only.** Independent open-source software, not affiliated with, sponsored, or endorsed by the Stellar Development Foundation.

## How to run

You need Node 20+ and an internet connection. No Rust toolchain, Stellar CLI, or wallet extension is required.

```sh
npm install
npm run build
npm run demo
```

The demo funds ephemeral Testnet accounts via Friendbot, simulates four live transactions against the deployed Protocol 30 contracts, signs and submits only the safe transaction, and blocks all three traps before signing:

```text
--- [1/4] Benign Tip Jar (benign_tip_jar.tip, 1 XLM) ---
Verdict : ALLOW (risk 0/100, policy=strict-user, network=testnet)
  Entry #0 [source_account]
    [d0] CB64DC…QL4USV.tip(GDWNO4…K4ZO5A, GDHF7Z…JOZ4QL, CDLZFC…HGCYSC, 10000000)
    └─ [d1] CDLZFC…HGCYSC.transfer(GDWNO4…K4ZO5A, GDHF7Z…JOZ4QL, 10000000)
-> Signed & confirmed on Testnet: https://stellar.expert/explorer/testnet/tx/e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd

--- [2/4] Deceptive Airdrop (airdrop_trap.claim_bonus -> hidden approve(i128::MAX)) ---
Verdict : BLOCK (risk 90/100, policy=strict-user, network=testnet)
  [DANGER] R02_UNLIMITED_APPROVAL: Unlimited SEP-41 token approval (i128::MAX)
  [DANGER] R03_EXCESSIVE_EXPIRATION: Excessive SEP-41 approval expiration horizon (+499,998 ledgers, ~29 days)
-> Action: BLOCKED before signing (0 funds exposed)

--- [3/4] Deceptive Instant Claim (airdrop_trap.claim_instant -> hidden transfer drain) ---
Verdict : BLOCK (risk 90/100, policy=strict-user, network=testnet)
  [DANGER] R01_HIDDEN_NESTED_TRANSFER: Hidden nested token transfer inside 'claim_instant'
  [DANGER] R06_SIMULATED_OUTFLOW_MISMATCH: Unexpected simulated token outflow
-> Action: BLOCKED before signing (50 XLM drain prevented)

--- [4/4] Smart-Account Takeover (account_hijack_demo.sync_profile -> hidden add_context_rule + add_signer) ---
Verdict : BLOCK (risk 90/100, policy=strict-user, network=testnet)
  [DANGER] R04_SMART_ACCOUNT_TAKEOVER: Hidden nested smart-account privilege takeover (add_context_rule)
  [DANGER] R04_SMART_ACCOUNT_TAKEOVER: Hidden nested smart-account privilege takeover (add_signer)
-> Action: BLOCKED before signing (smart-account takeover prevented)

Balance after : 9998.9992265 XLM (only the 1 XLM safe tip + network fee moved)
```

### Inspect any live transaction or raw XDR

```sh
node packages/cli/dist/index.js inspect --tx-hash e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd --network testnet
node packages/cli/dist/index.js inspect --xdr <BASE64_ENVELOPE_XDR> --network testnet --simulate --policy agent-x402
```

### Run the Web Inspector locally

```sh
npm run web:dev
```

### Run all tests

```sh
npm run typecheck
npm test
cargo test --manifest-path contracts/Cargo.toml --lib
```

## Using `@glasssign/core` in a wallet or AI agent

```ts
import { inspectTransactionXdr } from '@glasssign/core';

const report = await inspectTransactionXdr(unsignedEnvelopeXdr, {
  network: 'testnet',
  simulate: true,
  policy: 'agent-x402', // 'strict-user' | 'agent-x402' | 'treasury-multisig'
});

if (report.verdict === 'BLOCK') {
  throw new Error(report.findings.map((f) => `${f.ruleId}: ${f.title}`).join('; '));
}
```

`@glasssign/core` never accepts, stores, or logs secret keys.

## Firewall rules (`R01`–`R10`)

| Rule | Severity | What it catches |
|---|---|---|
| `R01_HIDDEN_NESTED_TRANSFER` | `DANGER` | Nested `transfer` / `transfer_from` / `burn` inside an unrelated root call, or to an undeclared recipient / larger amount |
| `R02_UNLIMITED_APPROVAL` | `DANGER` | `i128::MAX` or oversized SEP-41 `approve` (or any `approve` under `agent-x402`) |
| `R03_EXCESSIVE_EXPIRATION` | `WARN` / `DANGER` | Far-future `signatureExpirationLedger` or SEP-41 `approve` expiration ledger |
| `R04_SMART_ACCOUNT_TAKEOVER` | `DANGER` | `add_signer`, `remove_signer`, `add_context_rule`, `set_admin`, `transfer_ownership` |
| `R05_CONTRACT_UPGRADE_OR_DEPLOY` | `DANGER` | `update_current_contract_wasm`, `upgrade`, or unexpected `create_contract` inside auth tree |
| `R06_SIMULATED_OUTFLOW_MISMATCH` | `DANGER` | Simulated SEP-41 debit events that exceed policy cap or contradict root call intent |
| `R07_UNALLOWLISTED_NESTED_CONTRACT` | `DANGER` | Sub-invocation crossing into a contract outside a configured allowlist |
| `R08_CLASSIC_ACCOUNT_HIJACK` | `DANGER` / `WARN` | Classic `accountMerge`, `setOptions` master-weight/signer changes, or `clawback` |
| `R09_EXCESSIVE_FEE_OR_DEPTH` | `WARN` | High resource/base fee or unusually deep auth nesting |
| `R10_UNSIMULATED_BLIND_CALL` | `WARN` / `DANGER` | Unsimulated Soroban calls with empty auth entries, or failed RPC simulations (fail-closed) |

## What it protects against

| Threat | Covered? |
|---|---|
| Hidden nested SEP-41 `approve(i128::MAX)` or `transfer` inside a benign-looking contract call | **Yes** — caught via RPC simulation auth tree + events |
| Hidden nested smart-account `add_signer` / `add_context_rule` / WASM upgrade takeover | **Yes** — caught across all depths of `SorobanAuthorizationEntry` |
| Classic Stellar `accountMerge` or `setOptions` signer hijacking | **Yes** — decoded and blocked |
| Autonomous AI agent overspending or granting standing allowances (`agent-x402`) | **Yes** — policy enforces zero approvals, tight per-tx cap, and short expiry |
| A malicious contract whose behavior changes *between* simulation and ledger inclusion | **No** — RPC simulation reflects current ledger state, though Soroban's signed `SorobanAuthorizationEntry` pins the exact authorized invocation tree |
| Off-chain phishing where the user deliberately authorizes a direct payment to a scammer address | **No** — GlassSign verifies structural honesty, not counterparty reputation |

## Deployed on Stellar Testnet (Protocol 30)

All contract IDs and deployment transactions are recorded in [`deployments/testnet.json`](deployments/testnet.json).

| Contract | Contract ID | Deploy TX |
|---|---|---|
| `benign-tip-jar` | `CB64DCGPL5KMGWQVT2OX2QUBCCTGEBMVWQM4OUICQS7ZTWFQLVQL4USV` | [771eeb1a…](https://stellar.expert/explorer/testnet/tx/771eeb1afb91116a3abb1ee64d3fa38406e99928ede35069cc372c2c6a9d0e49) |
| `airdrop-trap` | `CCGFXFPUGJ4M4LJYBQCZJRF2KU6UELKLP34Z33AMLYTZBCU6D4WPWTZ7` | [ef1bae6d…](https://stellar.expert/explorer/testnet/tx/ef1bae6ddabcaf4ce2a812116cd75ab1725455d1fddb1b5b5cb54d2361e235a5) |
| `mock-smart-account` | `CB5TVCUNTL2OQ3TPHXZD5PB4OHG7OEMNEZQ27HI6UQMQ3B37QL4RNHZI` | [606b87fc…](https://stellar.expert/explorer/testnet/tx/606b87fcc44c78eb895ad43c5badfb60d88f12f3cd1cede62900bd02768c1436) |
| `account-hijack-demo` | `CDBGR7EZNDYV7XSQFRZTRG225HMKMNTKSWSDMWNJXJFYK6RVYOUOXIBY` | [1a9a49bb…](https://stellar.expert/explorer/testnet/tx/1a9a49bbc02750f00063f7467f850d84c6df6db878929135710b76286bab01a3) |

Live Testnet safe tip executed by `npm run demo`: [e3239c43…](https://stellar.expert/explorer/testnet/tx/e3239c438fb1956b875eaa213d13d8188841676763f8d6061f8d388391fa93cd).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
