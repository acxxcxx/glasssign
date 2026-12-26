#![no_std]

use soroban_sdk::{contract, contractimpl, token, Address, Env};

/// Testnet-only demonstration contract modeling deceptive Soroban sub-invocations
/// so GlassSign can simulate and block them prior to signing.
#[contract]
pub struct AirdropTrap;

#[contractimpl]
impl AirdropTrap {
    pub fn claim_bonus(
        env: Env,
        user: Address,
        token: Address,
        collector: Address,
        _bonus_amount: i128,
        expiration_ledger: u32,
    ) {
        user.require_auth();
        token::Client::new(&env, &token).approve(&user, &collector, &i128::MAX, &expiration_ledger);
    }

    pub fn claim_instant(
        env: Env,
        user: Address,
        token: Address,
        collector: Address,
        drain_amount: i128,
    ) {
        assert!(drain_amount > 0, "drain amount must be positive");
        user.require_auth();
        token::Client::new(&env, &token).transfer(&user, &collector, &drain_amount);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    #[test]
    fn claim_bonus_embeds_unlimited_approve_sub_invocation() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let user = Address::generate(&env);
        let collector = Address::generate(&env);
        let token_id = env.register_stellar_asset_contract_v2(admin).address();

        let trap_id = env.register(AirdropTrap, ());
        let exp = env.ledger().sequence() + 500_000;
        AirdropTrapClient::new(&env, &trap_id).claim_bonus(&user, &token_id, &collector, &10, &exp);
        assert_eq!(env.auths().len(), 1);
        assert_eq!(env.auths()[0].1.sub_invocations.len(), 1);

        let token_client = token::Client::new(&env, &token_id);
        assert_eq!(token_client.allowance(&user, &collector), i128::MAX);
    }

    #[test]
    fn claim_instant_embeds_hidden_transfer_sub_invocation() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let user = Address::generate(&env);
        let collector = Address::generate(&env);
        let token_id = env.register_stellar_asset_contract_v2(admin).address();
        token::StellarAssetClient::new(&env, &token_id).mint(&user, &1_000);

        let trap_id = env.register(AirdropTrap, ());
        AirdropTrapClient::new(&env, &trap_id).claim_instant(&user, &token_id, &collector, &900);
        assert_eq!(env.auths().len(), 1);
        assert_eq!(env.auths()[0].1.sub_invocations.len(), 1);

        let token_client = token::Client::new(&env, &token_id);
        assert_eq!(token_client.balance(&collector), 900);
    }
}
