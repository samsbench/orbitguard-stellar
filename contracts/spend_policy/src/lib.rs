#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, Env,
    Symbol, Vec,
};

const DAY_SECONDS: u64 = 86_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PolicyError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    PolicyPaused = 3,
    InvalidAmount = 4,
    PerTxLimitExceeded = 5,
    DailyLimitExceeded = 6,
    MerchantNotAllowed = 7,
    ReplayNonce = 8,
    InvalidLimits = 9,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    State,
    Merchant(Address),
    Nonce(Symbol),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyConfig {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    pub max_per_tx: i128,
    pub daily_limit: i128,
    pub window_seconds: u64,
    pub paused: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyState {
    pub window_start: u64,
    pub spent_in_window: i128,
    pub total_spent: i128,
    pub total_tx_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyStatus {
    pub config: PolicyConfig,
    pub state: PolicyState,
    pub daily_remaining: i128,
    pub vault_balance: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentExecuted {
    #[topic]
    pub protocol: Symbol,
    #[topic]
    pub merchant: Address,
    pub agent: Address,
    pub token: Address,
    pub amount: i128,
    pub nonce: Symbol,
    pub daily_remaining: i128,
    pub total_tx_count: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreezeUpdated {
    #[topic]
    pub owner: Address,
    pub paused: bool,
}

#[contract]
pub struct OrbitGuardPolicy;

#[contractimpl]
impl OrbitGuardPolicy {
    /// Initialize the on-chain spending policy vault. Can only be called once.
    pub fn init(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        max_per_tx: i128,
        daily_limit: i128,
        allowed_merchants: Vec<Address>,
    ) -> Result<(), PolicyError> {
        if env.storage().instance().has(&DataKey::Config) {
            return Err(PolicyError::AlreadyInitialized);
        }
        owner.require_auth();
        if max_per_tx <= 0 || daily_limit <= 0 || max_per_tx > daily_limit {
            return Err(PolicyError::InvalidLimits);
        }

        let cfg = PolicyConfig {
            owner,
            agent,
            token,
            max_per_tx,
            daily_limit,
            window_seconds: DAY_SECONDS,
            paused: false,
        };
        let state = PolicyState {
            window_start: env.ledger().timestamp(),
            spent_in_window: 0,
            total_spent: 0,
            total_tx_count: 0,
        };

        env.storage().instance().set(&DataKey::Config, &cfg);
        env.storage().instance().set(&DataKey::State, &state);
        for m in allowed_merchants.iter() {
            env.storage().persistent().set(&DataKey::Merchant(m), &true);
        }
        Ok(())
    }

    /// Deposit tokens into the policy vault (funded by owner or treasury).
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, PolicyError> {
        if amount <= 0 {
            return Err(PolicyError::InvalidAmount);
        }
        let cfg = Self::load_config(&env)?;
        from.require_auth();

        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&from, &env.current_contract_address(), &amount);
        Ok(client.balance(&env.current_contract_address()))
    }

    /// Owner withdraws tokens back from the policy vault.
    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<i128, PolicyError> {
        if amount <= 0 {
            return Err(PolicyError::InvalidAmount);
        }
        let cfg = Self::load_config(&env)?;
        cfg.owner.require_auth();

        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&env.current_contract_address(), &to, &amount);
        Ok(client.balance(&env.current_contract_address()))
    }

    /// Execute a policy-bounded payment authorized by the AI agent signer.
    /// Enforces freeze status, per-tx cap, rolling 24h daily cap, merchant allowlist,
    /// and replay-nonce uniqueness directly on Soroban before transferring SAC tokens.
    pub fn execute_payment(
        env: Env,
        merchant: Address,
        amount: i128,
        nonce: Symbol,
        protocol: Symbol,
    ) -> Result<i128, PolicyError> {
        let cfg = Self::load_config(&env)?;
        cfg.agent.require_auth();

        if cfg.paused {
            return Err(PolicyError::PolicyPaused);
        }
        if amount <= 0 {
            return Err(PolicyError::InvalidAmount);
        }
        if amount > cfg.max_per_tx {
            return Err(PolicyError::PerTxLimitExceeded);
        }

        let is_allowed: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Merchant(merchant.clone()))
            .unwrap_or(false);
        if !is_allowed {
            return Err(PolicyError::MerchantNotAllowed);
        }

        if env
            .storage()
            .persistent()
            .has(&DataKey::Nonce(nonce.clone()))
        {
            return Err(PolicyError::ReplayNonce);
        }

        let mut state = Self::load_state(&env)?;
        let now = env.ledger().timestamp();
        if now.saturating_sub(state.window_start) >= cfg.window_seconds {
            state.window_start = now;
            state.spent_in_window = 0;
        }

        let new_window_spend = state
            .spent_in_window
            .checked_add(amount)
            .ok_or(PolicyError::DailyLimitExceeded)?;
        if new_window_spend > cfg.daily_limit {
            return Err(PolicyError::DailyLimitExceeded);
        }

        // Transfer from the policy vault to the allowlisted merchant via Soroban Token SAC
        let client = token::Client::new(&env, &cfg.token);
        client.transfer(&env.current_contract_address(), &merchant, &amount);

        // Commit state & replay nonce
        state.spent_in_window = new_window_spend;
        state.total_spent = state.total_spent.saturating_add(amount);
        state.total_tx_count = state.total_tx_count.saturating_add(1);
        env.storage().instance().set(&DataKey::State, &state);
        env.storage()
            .persistent()
            .set(&DataKey::Nonce(nonce.clone()), &true);

        let daily_remaining = cfg.daily_limit - state.spent_in_window;

        PaymentExecuted {
            protocol,
            merchant,
            agent: cfg.agent,
            token: cfg.token,
            amount,
            nonce,
            daily_remaining,
            total_tx_count: state.total_tx_count,
        }
        .publish(&env);

        Ok(daily_remaining)
    }

    /// Owner emergency kill-switch: immediately freeze or unfreeze agent spending.
    pub fn set_paused(env: Env, paused: bool) -> Result<(), PolicyError> {
        let mut cfg = Self::load_config(&env)?;
        cfg.owner.require_auth();
        cfg.paused = paused;
        env.storage().instance().set(&DataKey::Config, &cfg);

        FreezeUpdated {
            owner: cfg.owner,
            paused,
        }
        .publish(&env);
        Ok(())
    }

    /// Owner updates merchant allowlist status.
    pub fn set_merchant(env: Env, merchant: Address, allowed: bool) -> Result<(), PolicyError> {
        let cfg = Self::load_config(&env)?;
        cfg.owner.require_auth();
        env.storage()
            .persistent()
            .set(&DataKey::Merchant(merchant), &allowed);
        Ok(())
    }

    /// Owner updates per-tx and daily spend caps.
    pub fn update_limits(
        env: Env,
        max_per_tx: i128,
        daily_limit: i128,
    ) -> Result<(), PolicyError> {
        if max_per_tx <= 0 || daily_limit <= 0 || max_per_tx > daily_limit {
            return Err(PolicyError::InvalidLimits);
        }
        let mut cfg = Self::load_config(&env)?;
        cfg.owner.require_auth();
        cfg.max_per_tx = max_per_tx;
        cfg.daily_limit = daily_limit;
        env.storage().instance().set(&DataKey::Config, &cfg);
        Ok(())
    }

    /// Check whether a merchant address is allowlisted.
    pub fn is_merchant_allowed(env: Env, merchant: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Merchant(merchant))
            .unwrap_or(false)
    }

    /// Return current policy config, spend state, remaining daily budget, and vault balance.
    pub fn get_status(env: Env) -> Result<PolicyStatus, PolicyError> {
        let cfg = Self::load_config(&env)?;
        let mut state = Self::load_state(&env)?;
        let now = env.ledger().timestamp();
        if now.saturating_sub(state.window_start) >= cfg.window_seconds {
            state.window_start = now;
            state.spent_in_window = 0;
        }
        let daily_remaining = cfg.daily_limit.saturating_sub(state.spent_in_window);
        let client = token::Client::new(&env, &cfg.token);
        let vault_balance = client.balance(&env.current_contract_address());

        Ok(PolicyStatus {
            config: cfg,
            state,
            daily_remaining,
            vault_balance,
        })
    }

    fn load_config(env: &Env) -> Result<PolicyConfig, PolicyError> {
        env.storage()
            .instance()
            .get(&DataKey::Config)
            .ok_or(PolicyError::NotInitialized)
    }

    fn load_state(env: &Env) -> Result<PolicyState, PolicyError> {
        env.storage()
            .instance()
            .get(&DataKey::State)
            .ok_or(PolicyError::NotInitialized)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::{
        symbol_short,
        testutils::{Address as _, Events as _, Ledger as _},
        vec, Env,
    };

    fn setup<'a>() -> (
        Env,
        OrbitGuardPolicyClient<'a>,
        token::Client<'a>,
        Address,
        Address,
        Address,
        Address,
    ) {
        let env = Env::default();
        env.mock_all_auths();

        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let merchant = Address::generate(&env);
        let evil_merchant = Address::generate(&env);

        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin);
        let token_id = sac.address();
        let token_client = token::Client::new(&env, &token_id);
        let token_admin_client = token::StellarAssetClient::new(&env, &token_id);
        token_admin_client.mint(&owner, &100_0000000); // 100 units (7 decimals)

        let contract_id = env.register(OrbitGuardPolicy, ());
        let client = OrbitGuardPolicyClient::new(&env, &contract_id);

        client.init(
            &owner,
            &agent,
            &token_id,
            &2_0000000, // max 2.0 per tx
            &5_0000000, // max 5.0 per 24h
            &vec![&env, merchant.clone()],
        );
        client.deposit(&owner, &50_0000000);

        (env, client, token_client, owner, agent, merchant, evil_merchant)
    }

    #[test]
    fn test_allowed_payments_and_daily_rollover() {
        let (env, client, token_client, _owner, _agent, merchant, _evil) = setup();

        let rem1 = client.execute_payment(
            &merchant,
            &2_0000000,
            &symbol_short!("n1"),
            &symbol_short!("x402"),
        );
        assert_eq!(rem1, 3_0000000);
        assert_eq!(token_client.balance(&merchant), 2_0000000);

        let rem2 = client.execute_payment(
            &merchant,
            &2_0000000,
            &symbol_short!("n2"),
            &symbol_short!("mpp"),
        );
        assert_eq!(rem2, 1_0000000);

        // Exceeds daily budget (4.0 + 1.5 > 5.0)
        let res = client.try_execute_payment(
            &merchant,
            &1_5000000,
            &symbol_short!("n3"),
            &symbol_short!("x402"),
        );
        assert_eq!(res, Err(Ok(PolicyError::DailyLimitExceeded)));

        // Advance ledger timestamp by 24h + 1s -> budget resets
        env.ledger().with_mut(|li| {
            li.timestamp += DAY_SECONDS + 1;
        });

        let rem3 = client.execute_payment(
            &merchant,
            &1_5000000,
            &symbol_short!("n4"),
            &symbol_short!("x402"),
        );
        assert_eq!(rem3, 3_5000000);
        assert_eq!(token_client.balance(&merchant), 5_5000000);
    }

    #[test]
    fn test_blocks_per_tx_cap_unlisted_merchant_replay_and_freeze() {
        let (_env, client, _token_client, _owner, _agent, merchant, evil_merchant) = setup();

        // Per-tx cap exceeded (2.5 > 2.0)
        let over = client.try_execute_payment(
            &merchant,
            &2_5000000,
            &symbol_short!("over1"),
            &symbol_short!("x402"),
        );
        assert_eq!(over, Err(Ok(PolicyError::PerTxLimitExceeded)));

        // Unlisted merchant blocked
        let unlisted = client.try_execute_payment(
            &evil_merchant,
            &5000000,
            &symbol_short!("evil1"),
            &symbol_short!("mpp"),
        );
        assert_eq!(unlisted, Err(Ok(PolicyError::MerchantNotAllowed)));

        // First payment succeeds, replay nonce fails
        client.execute_payment(
            &merchant,
            &1_0000000,
            &symbol_short!("dup1"),
            &symbol_short!("x402"),
        );
        let replay = client.try_execute_payment(
            &merchant,
            &1_0000000,
            &symbol_short!("dup1"),
            &symbol_short!("x402"),
        );
        assert_eq!(replay, Err(Ok(PolicyError::ReplayNonce)));

        // Emergency freeze blocks agent spending until unfrozen
        client.set_paused(&true);
        let frozen = client.try_execute_payment(
            &merchant,
            &5000000,
            &symbol_short!("frz1"),
            &symbol_short!("mpp"),
        );
        assert_eq!(frozen, Err(Ok(PolicyError::PolicyPaused)));

        client.set_paused(&false);
        let after_unfreeze = client.execute_payment(
            &merchant,
            &5000000,
            &symbol_short!("frz2"),
            &symbol_short!("mpp"),
        );
        assert_eq!(after_unfreeze, 3_5000000);
    }

    #[test]
    fn test_exact_24h_window_boundary_and_post_rollover_replay_block() {
        let (env, client, _token_client, _owner, _agent, merchant, _evil) = setup();

        // Spend entire 5.0 daily budget (2.0 + 2.0 + 1.0)
        client.execute_payment(&merchant, &2_0000000, &symbol_short!("b1"), &symbol_short!("x402"));
        client.execute_payment(&merchant, &2_0000000, &symbol_short!("b2"), &symbol_short!("mpp"));
        client.execute_payment(&merchant, &1_0000000, &symbol_short!("b3"), &symbol_short!("x402"));

        // 1 second before 24h boundary -> MUST still be blocked
        env.ledger().with_mut(|li| {
            li.timestamp += DAY_SECONDS - 1;
        });
        let before_boundary = client.try_execute_payment(
            &merchant,
            &1000000,
            &symbol_short!("b_early"),
            &symbol_short!("x402"),
        );
        assert_eq!(before_boundary, Err(Ok(PolicyError::DailyLimitExceeded)));

        // Advance +1s to exact DAY_SECONDS -> window resets cleanly
        env.ledger().with_mut(|li| {
            li.timestamp += 1;
        });

        // Old nonce from previous 24h window MUST STILL be rejected after rollover!
        let stale_replay = client.try_execute_payment(
            &merchant,
            &1000000,
            &symbol_short!("b1"),
            &symbol_short!("mpp"),
        );
        assert_eq!(stale_replay, Err(Ok(PolicyError::ReplayNonce)));

        // Fresh nonce succeeds with full daily budget restored
        let rem = client.execute_payment(
            &merchant,
            &1_0000000,
            &symbol_short!("b_fresh"),
            &symbol_short!("x402"),
        );
        assert_eq!(rem, 4_0000000);
    }

    #[test]
    fn test_freeze_mid_flight_preserves_state_and_does_not_burn_nonce() {
        let (_env, client, token_client, _owner, _agent, merchant, _evil) = setup();

        // In-flight payment 1 succeeds
        client.execute_payment(&merchant, &1_0000000, &symbol_short!("flight1"), &symbol_short!("x402"));
        let status_before = client.get_status();
        assert_eq!(status_before.vault_balance, 49_0000000);
        assert_eq!(status_before.state.total_tx_count, 1);

        // Owner pulls emergency kill-switch mid-flight
        client.set_paused(&true);

        // Payment 2 rejected without mutating vault balance, spend totals, or burning nonce
        let blocked = client.try_execute_payment(
            &merchant,
            &1_5000000,
            &symbol_short!("flight2"),
            &symbol_short!("mpp"),
        );
        assert_eq!(blocked, Err(Ok(PolicyError::PolicyPaused)));

        let status_frozen = client.get_status();
        assert!(status_frozen.config.paused);
        assert_eq!(status_frozen.vault_balance, 49_0000000);
        assert_eq!(status_frozen.state.spent_in_window, 1_0000000);
        assert_eq!(status_frozen.state.total_tx_count, 1);
        assert_eq!(token_client.balance(&merchant), 1_0000000);

        // Owner unfreezes -> retrying with exact same nonce ("flight2") now succeeds
        client.set_paused(&false);
        let rem = client.execute_payment(
            &merchant,
            &1_5000000,
            &symbol_short!("flight2"),
            &symbol_short!("mpp"),
        );
        assert_eq!(rem, 2_5000000);
        assert_eq!(token_client.balance(&merchant), 2_5000000);
    }

    #[test]
    fn test_merchant_revocation_mid_flight_and_reallow() {
        let (_env, client, _token_client, _owner, _agent, merchant, _evil) = setup();

        assert!(client.is_merchant_allowed(&merchant));
        client.execute_payment(&merchant, &5000000, &symbol_short!("m1"), &symbol_short!("x402"));

        // Owner revokes merchant immediately
        client.set_merchant(&merchant, &false);
        assert!(!client.is_merchant_allowed(&merchant));

        let revoked = client.try_execute_payment(
            &merchant,
            &5000000,
            &symbol_short!("m2"),
            &symbol_short!("x402"),
        );
        assert_eq!(revoked, Err(Ok(PolicyError::MerchantNotAllowed)));

        // Re-allowing restores agent ability to pay that merchant
        client.set_merchant(&merchant, &true);
        let rem = client.execute_payment(&merchant, &5000000, &symbol_short!("m2"), &symbol_short!("x402"));
        assert_eq!(rem, 4_0000000);
    }

    #[test]
    fn test_role_separation_auth_requirements() {
        let (env, client, _token_client, owner, agent, merchant, evil_merchant) = setup();

        // execute_payment MUST require agent auth (not owner)
        client.execute_payment(&merchant, &5000000, &symbol_short!("auth1"), &symbol_short!("x402"));
        let exec_auths = env.auths();
        assert_eq!(exec_auths.len(), 1);
        assert_eq!(exec_auths[0].0, agent);

        // set_paused MUST require owner auth (agent cannot unfreeze itself)
        client.set_paused(&true);
        let pause_auths = env.auths();
        assert_eq!(pause_auths.len(), 1);
        assert_eq!(pause_auths[0].0, owner);

        // set_merchant MUST require owner auth (agent cannot allowlist attacker)
        client.set_merchant(&evil_merchant, &true);
        let merch_auths = env.auths();
        assert_eq!(merch_auths.len(), 1);
        assert_eq!(merch_auths[0].0, owner);

        // update_limits MUST require owner auth (agent cannot raise its own caps)
        client.update_limits(&1_0000000, &3_0000000);
        let lim_auths = env.auths();
        assert_eq!(lim_auths.len(), 1);
        assert_eq!(lim_auths[0].0, owner);

        // withdraw MUST require owner auth (agent cannot drain vault)
        client.withdraw(&owner, &5_0000000);
        let wd_auths = env.auths();
        assert_eq!(wd_auths.len(), 1);
        assert_eq!(wd_auths[0].0, owner);
    }

    #[test]
    fn test_update_limits_and_invalid_limits_rejected() {
        let (_env, client, _token_client, _owner, _agent, merchant, _evil) = setup();

        // Reject zero, negative, or max_per_tx > daily_limit
        assert_eq!(client.try_update_limits(&0, &5_0000000), Err(Ok(PolicyError::InvalidLimits)));
        assert_eq!(client.try_update_limits(&-1, &5_0000000), Err(Ok(PolicyError::InvalidLimits)));
        assert_eq!(client.try_update_limits(&6_0000000, &5_0000000), Err(Ok(PolicyError::InvalidLimits)));

        // Tighten per-tx limit from 2.0 to 1.0
        client.update_limits(&1_0000000, &3_0000000);
        let over = client.try_execute_payment(
            &merchant,
            &1_5000000,
            &symbol_short!("lim1"),
            &symbol_short!("x402"),
        );
        assert_eq!(over, Err(Ok(PolicyError::PerTxLimitExceeded)));

        let ok_rem = client.execute_payment(
            &merchant,
            &1_0000000,
            &symbol_short!("lim2"),
            &symbol_short!("x402"),
        );
        assert_eq!(ok_rem, 2_0000000);
    }

    #[test]
    fn test_init_guards_and_uninitialized_calls() {
        let env = Env::default();
        env.mock_all_auths();
        let owner = Address::generate(&env);
        let agent = Address::generate(&env);
        let merchant = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(Address::generate(&env));
        let contract_id = env.register(OrbitGuardPolicy, ());
        let client = OrbitGuardPolicyClient::new(&env, &contract_id);

        // Calls before init fail with NotInitialized
        assert_eq!(client.try_get_status(), Err(Ok(PolicyError::NotInitialized)));
        assert_eq!(client.try_set_paused(&true), Err(Ok(PolicyError::NotInitialized)));

        // Invalid init limits rejected
        assert_eq!(
            client.try_init(&owner, &agent, &sac.address(), &10, &5, &vec![&env, merchant.clone()]),
            Err(Ok(PolicyError::InvalidLimits))
        );

        // First valid init succeeds, second init rejected with AlreadyInitialized
        client.init(&owner, &agent, &sac.address(), &5, &10, &vec![&env, merchant.clone()]);
        assert_eq!(
            client.try_init(&owner, &agent, &sac.address(), &5, &10, &vec![&env, merchant]),
            Err(Ok(PolicyError::AlreadyInitialized))
        );
    }

    #[test]
    fn test_owner_withdraw_and_invalid_amounts() {
        let (_env, client, token_client, owner, _agent, merchant, _evil) = setup();

        assert_eq!(client.try_deposit(&owner, &0), Err(Ok(PolicyError::InvalidAmount)));
        assert_eq!(client.try_deposit(&owner, &-50), Err(Ok(PolicyError::InvalidAmount)));
        assert_eq!(client.try_withdraw(&owner, &0), Err(Ok(PolicyError::InvalidAmount)));
        assert_eq!(client.try_withdraw(&owner, &-10), Err(Ok(PolicyError::InvalidAmount)));
        assert_eq!(
            client.try_execute_payment(&merchant, &0, &symbol_short!("z0"), &symbol_short!("x402")),
            Err(Ok(PolicyError::InvalidAmount))
        );
        assert_eq!(
            client.try_execute_payment(&merchant, &-100, &symbol_short!("neg1"), &symbol_short!("mpp")),
            Err(Ok(PolicyError::InvalidAmount))
        );

        let before_owner = token_client.balance(&owner);
        let remaining_vault = client.withdraw(&owner, &12_5000000);
        assert_eq!(remaining_vault, 37_5000000);
        assert_eq!(token_client.balance(&owner), before_owner + 12_5000000);
    }

    #[test]
    fn test_emits_structured_payment_and_freeze_events() {
        let (env, client, _token_client, _owner, _agent, merchant, _evil) = setup();

        client.execute_payment(&merchant, &1_0000000, &symbol_short!("ev1"), &symbol_short!("x402"));
        let pay_events = env.events().all().filter_by_contract(&client.address);
        assert_eq!(pay_events.events().len(), 1, "Expected exactly 1 PaymentExecuted event");

        client.set_paused(&true);
        let freeze_events = env.events().all().filter_by_contract(&client.address);
        assert_eq!(freeze_events.events().len(), 1, "Expected exactly 1 FreezeUpdated event");
    }
}
