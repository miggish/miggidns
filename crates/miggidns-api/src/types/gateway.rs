//! HTTP types for the optional user gateway.
use super::*;
/// The body of `POST /auth/login`.
///
/// The gateway answers 200 with no body; the session token comes in
/// the `authorization` cookie (`Set-Cookie`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    /// The user's email address.
    pub email: String,
    /// The user's password.
    pub password: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

/// What `GET /instance` tells anyone, logged in or not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceInfo {
    /// No user exists yet: the first one sets the instance up
    /// (`POST /instance/setup`).
    pub setup_required: bool,
    /// Anyone may sign up; otherwise only with an invite.
    pub registration_open: bool,
}

/// The body of `POST /instance/setup`: the first user, who becomes instance
/// admin, verified. It makes no account (`Client::create_account` does).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceSetup {
    /// The admin's email address.
    pub email: String,
    /// The admin's password.
    pub password: String,
    /// The admin's display name.
    pub name: String,
}

impl fmt::Debug for InstanceSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceSetup")
            .field("email", &self.email)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The instance's settings (`GET /instance/settings`, instance admins only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceSettings {
    /// Anyone may sign up; otherwise only with an invite. A new instance is
    /// closed.
    pub registration_open: bool,
}

/// The body of `PATCH /instance/settings`: the settings to change. `None`
/// leaves one as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceSettingsPatch {
    /// Open or close the sign-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_open: Option<bool>,
}

/// An invite to sign up, made by an instance admin. It works once, until it
/// expires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invite {
    /// The invite's id.
    pub id: String,
    /// The only address that may use it, which then counts as verified;
    /// empty: anyone who has the link, who must then confirm the address.
    pub email: String,
    /// The admin who made it; absent once that user is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<User>,
    /// When it was made.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When it stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// When someone signed up with it; `None`: still open.
    #[serde(with = "time::serde::rfc3339::option")]
    pub used_at: Option<OffsetDateTime>,
    /// Who signed up with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<User>,
}

/// The body of `POST /instance/invites`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewInvite {
    /// The address to mail the invite to, the only one that may use it;
    /// empty: a link only, for anyone who has it.
    pub email: String,
}

/// The answer to `POST /instance/invites`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatedInvite {
    /// The new invite.
    pub invite: Invite,
    /// The sign-up link with the invite's token (`…/register?invite=…`);
    /// shown only now.
    pub link: String,
    /// The invite works, but mailing it failed: hand the link over another
    /// way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_error: Option<String>,
}

impl CreatedInvite {
    /// The invite's token from [`CreatedInvite::link`], as
    /// [`Register::invite`] takes it.
    pub fn token(&self) -> Option<&str> {
        let (_, query) = self.link.split_once('?')?;
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("invite="))
            .filter(|token| !token.is_empty())
    }
}

impl fmt::Debug for CreatedInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedInvite")
            .field("invite", &self.invite)
            .field("mail_error", &self.mail_error)
            .finish_non_exhaustive()
    }
}

/// What `POST /auth/invite` tells about an open invite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCheck {
    /// The only address that may use it; empty: any.
    pub email: String,
    /// When it stops working.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// The body of `POST /auth/register`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// The new user's email address; an invite with an address overrides
    /// it.
    pub email: String,
    /// The new user's password.
    pub password: String,
    /// The new user's display name.
    pub name: String,
    /// An invite's token ([`CreatedInvite::token`]); needed while sign-up is
    /// closed.
    pub invite: String,
}

impl fmt::Debug for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Register")
            .field("email", &self.email)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The answer to `POST /auth/register`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    /// The user may log in now (an invite mailed to the address); otherwise
    /// a confirmation link went out first.
    pub verified: bool,
}

/// The body of `POST /user/password`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordChange {
    /// The password now.
    pub current_password: String,
    /// The new one.
    pub new_password: String,
}

impl fmt::Debug for PasswordChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordChange").finish_non_exhaustive()
    }
}
