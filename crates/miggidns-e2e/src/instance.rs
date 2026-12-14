//! A control plane set up only over its HTTP API, the way a person does it
//! in a dashboard: no database writes, no mail.

use miggidns_api::{
    Client,
    types::{Account, InstanceSetup, NewApiToken, NewInvite, Register, TokenScope, User},
};

use crate::{ControlPlane, CpKind};

/// The password of every user the tests make.
pub const PASSWORD: &str = "e2e-password-123";

/// Who calls the API: a logged-in user (the gateway), or a token (the control
/// plane itself, which has no users).
pub struct Session {
    /// Calls the API with the session or token.
    pub client: Client,
    /// The user, as `GET /user` answers; `None` for a token.
    user: Option<User>,
    /// The session token or API token (a bearer token), for requests the
    /// client does not make ([`ControlPlane::get_as`]).
    pub token: String,
}

/// An instance after its setup: the admin and an account of theirs.
pub struct Instance {
    /// Who works in the account `main`: its first user, instance admin and
    /// member of `main` only (gateway); a token of `main` with the admin scope
    /// (direct). Either way another account's data is a 403.
    pub admin: Session,
    /// The account `main`.
    pub account: Account,
    /// Who does instance work (pools, accounts): an instance admin token,
    /// which may do everything everywhere, at the control plane itself (behind
    /// the gateway too: the instance's pools are not the gateway's).
    pub instance_admin: Client,
}

impl Instance {
    /// Sets a new instance up: behind the gateway `POST /instance/setup` with
    /// the admin `admin@e2e.test`, who logs in and makes their account `main`
    /// (the setup makes none); directly with tokens.
    pub async fn set_up(cp: &ControlPlane) -> Instance {
        if cp.kind() == CpKind::Direct {
            return Instance::set_up_with_tokens(cp).await;
        }
        let anon = cp.client();
        let email = "admin@e2e.test";
        anon.setup_instance(&InstanceSetup {
            email: email.into(),
            password: PASSWORD.into(),
            name: "Admin".into(),
        })
        .await
        .expect("instance setup");
        let admin = Session::log_in(&anon, email).await;
        let none = admin
            .client
            .list_accounts()
            .await
            .expect("the admin's accounts");
        assert!(none.is_empty(), "the setup makes no account: {none:?}");
        admin
            .client
            .create_account("main")
            .await
            .expect("the admin's account");
        let mut accounts = admin
            .client
            .list_accounts()
            .await
            .expect("the admin's accounts");
        assert_eq!(accounts.len(), 1, "{accounts:?}");
        at_cp(&admin, &accounts[0].id).await;
        // The instance's pools are not the gateway's: an operator works on
        // them at the control plane with an instance token.
        let instance_admin = cp.cp_client().with_token(cp.admin_token().await);
        Instance {
            instance_admin,
            admin,
            account: accounts.remove(0),
        }
    }

    /// The setup without the gateway: an instance admin token made with
    /// `admin-token create`, the account `main` made with it, and a token
    /// of `main` with the admin scope.
    async fn set_up_with_tokens(cp: &ControlPlane) -> Instance {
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

    /// Someone else's account `account` and who works in it: a new user
    /// `<user>@e2e.test` who makes it (gateway); an account the instance admin
    /// makes, with a token of it with the admin scope (direct).
    pub async fn other_account(
        &self,
        cp: &ControlPlane,
        user: &str,
        account: &str,
    ) -> (Session, Account) {
        if cp.kind() == CpKind::Direct {
            let made = self
                .instance_admin
                .create_account_for(account)
                .await
                .expect("another account");
            return (
                account_admin(cp, &self.instance_admin, &made.id).await,
                made,
            );
        }
        let session = self.add_user(cp, user).await;
        session
            .client
            .create_account(account)
            .await
            .expect("the user's account");
        let mut accounts = session.client.list_accounts().await.expect("accounts");
        assert_eq!(accounts.len(), 1, "{accounts:?}");
        let made = accounts.remove(0);
        at_cp(&session, &made.id).await;
        (session, made)
    }

    /// A new user `<name>@e2e.test`, signed up with an invite the admin
    /// makes for that address (so verified without mail), logged in. The
    /// user has no account yet.
    pub async fn add_user(&self, cp: &ControlPlane, name: &str) -> Session {
        let email = format!("{name}@e2e.test");
        let invite = self
            .admin
            .client
            .create_invite(&NewInvite {
                email: email.clone(),
            })
            .await
            .expect("invite");
        let anon = cp.client();
        let registered = anon
            .register(&Register {
                email: email.clone(),
                password: PASSWORD.into(),
                name: name.into(),
                invite: invite.token().expect("invite link with a token").into(),
            })
            .await
            .expect("sign-up with the invite");
        assert!(
            registered.verified,
            "an invite for the address vouches for it"
        );
        Session::log_in(&anon, &email).await
    }
}

impl Session {
    /// Logs `email` in with [`PASSWORD`].
    pub async fn log_in(anon: &Client, email: &str) -> Session {
        let token = anon
            .login(email, PASSWORD)
            .await
            .unwrap_or_else(|e| panic!("login {email}: {e}"));
        let client = anon.with_token(token.clone());
        let user = client.me().await.expect("GET /user");
        assert_eq!(user.email, email);
        Session {
            client,
            user: Some(user),
            token,
        }
    }

    /// The logged-in user; panics for a token (the control plane has
    /// no users: the platform's gateway keeps them).
    #[track_caller]
    pub fn user(&self) -> &User {
        self.user
            .as_ref()
            .expect("a user: the control plane has none (users are the gateway's)")
    }
}

/// A token of `account` with the admin scope, made by the instance admin.
/// One DNS call for the account through the gateway, as the dash makes
/// when it opens it: the gateway makes the account at the control plane
/// before an account's first DNS call, so the control plane has it after.
async fn at_cp(session: &Session, account: &str) {
    session
        .client
        .list_zones(account)
        .await
        .expect("the account's zones");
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
        user: None,
        token: made.secret,
    }
}
