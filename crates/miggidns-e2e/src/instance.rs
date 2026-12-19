//! Set up accounts through the control plane's token API.
use crate::ControlPlane;
use miggidns_api::{
    Client,
    types::{Account, NewApiToken, TokenScope},
};

/// A client authenticated with an account token.
pub struct Session {
    /// Client for this account.
    pub client: Client,
    /// Bearer token for raw HTTP requests.
    pub token: String,
}
/// An account and the clients that manage it.
pub struct Instance {
    /// Admin of the main account.
    pub admin: Session,
    /// Main account.
    pub account: Account,
    /// Instance admin for cross-account operations.
    pub instance_admin: Client,
}
impl Instance {
    /// Check account metadata returned by the direct API.
    pub fn assert_account(&self, account: &Account) {
        assert_eq!(account.owner, None);
        assert!(account.log_seq.is_some());
    }
    /// Create the main account with an instance token.
    pub async fn set_up(cp: &ControlPlane) -> Instance {
        let instance_admin = cp.client().with_token(cp.admin_token().await);
        let account = instance_admin
            .create_account_for("main")
            .await
            .expect("the account main");
        assert_eq!(account.name, "main");
        let admin = account_admin(cp, &instance_admin, &account.id).await;
        Instance {
            admin,
            account,
            instance_admin,
        }
    }

    /// Create another account and its admin token.
    pub async fn other_account(
        &self,
        cp: &ControlPlane,
        _user: &str,
        account: &str,
    ) -> (Session, Account) {
        let made = self
            .instance_admin
            .create_account_for(account)
            .await
            .expect("another account");
        (
            account_admin(cp, &self.instance_admin, &made.id).await,
            made,
        )
    }
}
async fn account_admin(cp: &ControlPlane, instance_admin: &Client, account: &str) -> Session {
    let made = instance_admin
        .create_token(
            account,
            &NewApiToken {
                name: "e2e".into(),
                scope: TokenScope::Admin,
            },
        )
        .await
        .expect("an admin token of the account");
    Session {
        client: cp.client().with_token(made.secret.clone()),
        token: made.secret,
    }
}
