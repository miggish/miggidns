//! Methods provided only by the external user gateway.
use super::*;
use crate::types::{
    CreatedInvite, InstanceInfo, InstanceSettings, InstanceSettingsPatch, InstanceSetup, Invite,
    InviteCheck, Login, NewInvite, PasswordChange, Register, Registered, User,
};
use http::HeaderMap;

const SESSION_COOKIE: &str = "authorization";

impl Client {
    /// Logs in (`POST /auth/login`) and returns the new session token, to
    /// use with [`Client::with_token`]. A session ends after 7 days without
    /// use, or 30 days after login.
    ///
    /// Wrong credentials are an [`Error::Api`] with status 401, too many
    /// failed attempts one with 429, an unconfirmed email one with 403.
    pub async fn login(&self, email: &str, password: &str) -> Result<String, Error> {
        let body = Login {
            email: email.to_owned(),
            password: password.to_owned(),
        };
        let answer = self
            .send(Method::POST, &["auth", "login"], Some(json_body(&body)?))
            .await?;
        session_cookie(&answer.headers)
            .ok_or_else(|| Error::Decode("the login answer has no session cookie".into()))
    }

    /// Ends this client's session (`POST /auth/logout`). Without a token, or
    /// with one that is no longer valid, it does nothing and succeeds.
    pub async fn logout(&self) -> Result<(), Error> {
        self.send(Method::POST, &["auth", "logout"], None)
            .await
            .map(drop)
    }

    /// Whether the instance still needs setting up and whether anyone may
    /// sign up (`GET /instance`, no login needed).
    pub async fn instance_info(&self) -> Result<InstanceInfo, Error> {
        self.get(&["instance"]).await
    }

    /// Sets a new instance up (`POST /instance/setup`, no login needed): the
    /// first user, instance admin and verified, without an account. 400 once
    /// the instance is set up.
    pub async fn setup_instance(&self, setup: &InstanceSetup) -> Result<(), Error> {
        self.call_empty(Method::POST, &["instance", "setup"], setup)
            .await
    }

    /// The instance's settings (`GET /instance/settings`); 403 for anyone
    /// but an instance admin.
    pub async fn instance_settings(&self) -> Result<InstanceSettings, Error> {
        self.get(&["instance", "settings"]).await
    }

    /// Changes the settings `patch` sets (`PATCH /instance/settings`) and
    /// returns them all.
    pub async fn update_instance_settings(
        &self,
        patch: &InstanceSettingsPatch,
    ) -> Result<InstanceSettings, Error> {
        self.call(Method::PATCH, &["instance", "settings"], patch)
            .await
    }

    /// The instance's invites, open and used, newest first (`GET
    /// /instance/invites`, instance admins).
    pub async fn list_invites(&self) -> Result<Vec<Invite>, Error> {
        self.list(&["instance", "invites"]).await
    }

    /// Makes an invite (`POST /instance/invites`, instance admins), mailed to
    /// `invite.email` if set. The answer's link is shown only now. 400 for an
    /// address that has a user already.
    pub async fn create_invite(&self, invite: &NewInvite) -> Result<CreatedInvite, Error> {
        self.call(Method::POST, &["instance", "invites"], invite)
            .await
    }

    /// Deletes an invite (`DELETE /instance/invites/{id}`); 404 for an
    /// unknown one.
    pub async fn delete_invite(&self, id: &str) -> Result<(), Error> {
        self.delete(&["instance", "invites", id]).await
    }

    /// Whether an invite's token still works and which address it is for
    /// (`POST /auth/invite`, no login needed); 400 for one that is unknown,
    /// used or expired.
    pub async fn check_invite(&self, token: &str) -> Result<InviteCheck, Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            token: &'a str,
        }
        self.call(Method::POST, &["auth", "invite"], &Body { token })
            .await
    }

    /// Signs up (`POST /auth/register`, no login needed). While sign-up is
    /// closed it needs an invite (403 without one, 400 for a bad one); 400
    /// for an address that has a user already.
    pub async fn register(&self, register: &Register) -> Result<Registered, Error> {
        self.call(Method::POST, &["auth", "register"], register)
            .await
    }

    /// Creates an account owned by the logged-in user (`POST /accounts`;
    /// sessions only, the gateway's). It answers with no body: the new account
    /// shows up in [`Client::list_accounts`].
    pub async fn create_account(&self, name: &str) -> Result<(), Error> {
        let body = NewAccount {
            name: name.to_owned(),
        };
        self.call_empty(Method::POST, &["accounts"], &body).await
    }

    /// Sets a new password (`POST /user/password`; sessions only). Every
    /// other session of the user ends. 400 for a wrong current password or
    /// a new one that is too weak, 429 after too many wrong ones.
    pub async fn change_password(&self, current: &str, new: &str) -> Result<(), Error> {
        let body = PasswordChange {
            current_password: current.to_owned(),
            new_password: new.to_owned(),
        };
        self.call_empty(Method::POST, &["user", "password"], &body)
            .await
    }

    /// Confirms an email address with the token of the link the gateway
    /// mailed (`POST /auth/verify`, no login needed); 400 for a token
    /// that is unknown, used or expired.
    pub async fn verify_email(&self, token: &str) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            token: &'a str,
        }
        self.call_empty(Method::POST, &["auth", "verify"], &Body { token })
            .await
    }

    /// Mails a new confirmation link to `email` if it is a user's that is
    /// not confirmed yet (`POST /auth/verify/resend`, no login needed). The
    /// answer is the same for any address; 429 when asked too often.
    pub async fn resend_verification(&self, email: &str) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
        }
        self.call_empty(Method::POST, &["auth", "verify", "resend"], &Body { email })
            .await
    }

    /// The logged-in user (`GET /user`).
    pub async fn me(&self) -> Result<User, Error> {
        self.get(&["user"]).await
    }
}
/// The session token in the answer's `Set-Cookie: authorization=…`.
pub(super) fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|cookie| cookie.split(';').next()?.split_once('='))
        .find(|(name, value)| name.trim() == SESSION_COOKIE && !value.trim().is_empty())
        .map(|(_, value)| value.trim().trim_matches('"').to_owned())
}
