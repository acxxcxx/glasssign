#![no_std]

use soroban_sdk::{contract, contractimpl, symbol_short, Address, Env, Symbol};

const SIGNER_KEY: Symbol = symbol_short!("SIGNER");
const RULE_KEY: Symbol = symbol_short!("RULE");

/// Minimal testnet smart-account interface exposing OpenZeppelin/Protocol-30-style
/// privileged rule & signer entrypoints for GlassSign takeover-detection demos.
#[contract]
pub struct MockSmartAccount;

#[contractimpl]
impl MockSmartAccount {
    pub fn add_signer(env: Env, owner: Address, signer: Address) {
        owner.require_auth();
        env.storage().instance().set(&SIGNER_KEY, &signer);
    }

    pub fn add_context_rule(env: Env, owner: Address, delegate: Address, role: Symbol) {
        owner.require_auth();
        env.storage().instance().set(&RULE_KEY, &(delegate, role));
    }

    pub fn last_signer(env: Env) -> Option<Address> {
        env.storage().instance().get(&SIGNER_KEY)
    }
}
