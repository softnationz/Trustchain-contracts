#![no_std]

use shared_types::{
    is_admin, DriverPreferenceUpdatedEvent, EscrowContractUpdatedEvent, TrustchainError,
    PendingPeerContractChange, StorageKey,
};

// Settlement contract for cross-border currency swaps through an admin-configured router.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, token, Address, Env,
    IntoVal, Symbol,
};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    EscrowContract,
    PendingEscrowContract,
    /// Trusted swap-router contract used by `execute_settlement_swap`.
    SwapRouter,
    /// Per-driver preferred payout asset recorded via
    /// `set_driver_preference` (Issue #459).
    DriverPreference(Address),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum SettlementError {
    SwapNotImplemented = 1,
    SwapRouterNotConfigured = 2,
    InvalidSwapParameters = 3,
    SwapOutputBelowMinimum = 4,
    InsufficientSwapBalance = 5,
    SwapInputNotConsumed = 6,
    InvalidSwapDeadline = 7,
    /// The requested payout token does not implement the token interface.
    InvalidPreferenceToken = 8,
}

#[contract]
pub struct SettlementContract;

#[contractimpl]
impl SettlementContract {
    /// Initialize the settlement contract
    pub fn init(env: Env, admin: Address, escrow_contract: Address) {
        if env.storage().instance().has(&StorageKey::Admin) {
            panic_with_error!(&env, TrustchainError::AlreadyInitialized);
        }
        admin.require_auth();
        // Issue #94: admin/escrow_contract must be distinct, non-self addresses.
        shared_types::validate_init_addresses(&env, &[&admin, &escrow_contract]);
        env.storage().instance().set(&StorageKey::Admin, &admin);
        env.storage().instance().set(&DataKey::EscrowContract, &escrow_contract);
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);
    }

    /// Get the settlement contract administrator.
    pub fn get_admin(env: Env) -> Address {
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);
        env.storage()
            .instance()
            .get(&StorageKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NotInitialized))
    }

    /// Propose a new administrator. Admin only; the handover only takes effect
    /// once the proposed candidate calls `accept_admin` (Issue #258).
    pub fn propose_admin(env: Env, admin: Address, new_admin: Address) {
        admin.require_auth();
        let stored_admin = env
            .storage()
            .instance()
            .get(&StorageKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NotInitialized));
        if admin != stored_admin {
            panic_with_error!(&env, TrustchainError::Unauthorized);
        }
        if new_admin == env.current_contract_address() || new_admin == stored_admin {
            panic_with_error!(&env, TrustchainError::InvalidAddress);
        }
        env.storage()
            .instance()
            .set(&StorageKey::PendingAdmin, &new_admin);
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);
    }

    /// Accept a pending administrator handover. Only the proposed candidate may
    /// call this, and only then is `StorageKey::Admin` updated (Issue #258).
    pub fn accept_admin(env: Env, new_admin: Address) {
        new_admin.require_auth();
        let pending: Address = env
            .storage()
            .instance()
            .get(&StorageKey::PendingAdmin)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NoPendingAdmin));
        if new_admin != pending {
            panic_with_error!(&env, TrustchainError::Unauthorized);
        }
        env.storage().instance().set(&StorageKey::Admin, &new_admin);
        env.storage().instance().remove(&StorageKey::PendingAdmin);
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);
    }

    /// Cancel a pending administrator handover. Admin only (Issue #258).
    pub fn cancel_admin_proposal(env: Env, admin: Address) {
        admin.require_auth();
        let stored_admin = env
            .storage()
            .instance()
            .get(&StorageKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NotInitialized));
        if admin != stored_admin {
            panic_with_error!(&env, TrustchainError::Unauthorized);
        }
        env.storage().instance().remove(&StorageKey::PendingAdmin);
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);
    }

    /// Get the pending administrator candidate, if any (Issue #258).
    pub fn get_pending_admin(env: Env) -> Option<Address> {
        env.storage().instance().get(&StorageKey::PendingAdmin)
    }

    /// Sweep any resting token balance held by the settlement contract to a
    /// non-self recipient. Admin only (Issue #261).
    ///
    /// `SettlementContract` carries zero tracked liabilities outside an active
    /// swap frame, so any positive balance is stray and can be recovered in
    /// full. Returns `0` without transferring or emitting an event when the
    /// balance is zero.
    pub fn sweep_untracked_balance(
        env: Env,
        admin: Address,
        token: Address,
        recipient: Address,
    ) -> i128 {
        admin.require_auth();
        if !is_admin(&env, &admin) {
            panic_with_error!(&env, TrustchainError::Unauthorized);
        }
        if recipient == env.current_contract_address() {
            panic_with_error!(&env, TrustchainError::InvalidAddress);
        }

        let token_client = token::Client::new(&env, &token);
        let balance = token_client.balance(&env.current_contract_address());
        if balance <= 0 {
            return 0;
        }

        token_client.transfer(&env.current_contract_address(), &recipient, &balance);
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);

        env.events().publish(
            (Symbol::new(&env, "untracked_balance_swept"),),
            (admin, token, balance, recipient),
        );

        balance
    }

    /// Propose an escrow contract address. Admin only; it takes effect after
    /// a three-day review period and separate confirmation.
    ///
    /// Emits `escrow_contract_updated` so off-chain indexers can track
    /// escrow rotations (Issue #588).
    pub fn set_escrow_contract(env: Env, admin: Address, new_escrow: Address) {
        admin.require_auth();
        let stored_admin = env
            .storage()
            .instance()
            .get(&StorageKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NotInitialized));
        if admin != stored_admin {
            panic_with_error!(&env, TrustchainError::Unauthorized);
        }
        if new_escrow == env.current_contract_address() || new_escrow == stored_admin {
            panic_with_error!(&env, TrustchainError::InvalidAddress);
        }
        let activates_at = env
            .ledger()
            .timestamp()
            .saturating_add(shared_types::PEER_CONTRACT_CHANGE_TIMELOCK_SECONDS);
        env.storage().instance().set(
            &DataKey::PendingEscrowContract,
            &PendingPeerContractChange {
                address: new_escrow.clone(),
                proposed_by: admin.clone(),
                activates_at,
            },
        );
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);

        env.events().publish(
            (soroban_sdk::Symbol::new(&env, "escrow_contract_change_proposed"),),
            (admin, new_escrow, activates_at),
        );
    }

    /// Cancel a pending escrow contract change. Admin only (Issue #258).
    pub fn cancel_escrow_contract_change(env: Env, admin: Address) {
        admin.require_auth();
        let stored_admin = env
            .storage()
            .instance()
            .get(&StorageKey::Admin)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NotInitialized));
        if admin != stored_admin {
            panic_with_error!(&env, TrustchainError::Unauthorized);
        }
        env.storage()
            .instance()
            .remove(&DataKey::PendingEscrowContract);
        env.storage()
            .instance()
            .extend_ttl(shared_types::ttl::LEDGER_TTL_THRESHOLD, shared_types::ttl::LEDGER_TTL_EXTEND_TO);
    }

    pub fn confirm_escrow_contract(env: Env) {
        let pending: PendingPeerContractChange = env
            .storage()
            .instance()
            .get(&DataKey::PendingEscrowContract)
            .unwrap_or_else(|| panic_with_error!(&env, TrustchainError::NoPendingContractChange));
        if env.ledger().timestamp() < pending.activates_at {
            panic_with_error!(&env, TrustchainError::Con