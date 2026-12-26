#![no_std]

use soroban_sdk::{contract, contractimpl, token, Address, Env};

#[contract]
pub struct BenignTipJar;

#[contractimpl]
impl BenignTipJar {
    pub fn tip(env: Env, from: Address, to: Address, token: Address, amount: i128) {
        assert!(amount > 0, "amount must be positive");
        from.require_auth();
        token::Client::new(&env, &token).transfer(&from, &to, &amount);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::Address as _;

    #[test]
    fn tip_transfers_exact_amount_with_single_nested_auth() {
        let env = Env::default();
        env.mock_all_auths();

        let admin = Address::generate(&env);
        let from = Address::generate(&env);
        let to = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(admin);
        let token_id = sac.address();

        token::StellarAssetClient::new(&env, &token_id).mint(&from, &500);
        let jar_id = env.register(BenignTipJar, ());
        BenignTipJarClient::new(&env, &jar_id).tip(&from, &to, &token_id, &125);
        assert_eq!(env.auths().len(), 1);
        assert_eq!(env.auths()[0].1.sub_invocations.len(), 1);

        let token_client = token::Client::new(&env, &token_id);
        assert_eq!(token_client.balance(&from), 375);
        assert_eq!(token_client.balance(&to), 125);
    }
}
