//! An instance is set up, users sign up and get accounts, all over HTTP
//! only: instance setup, invites, sign-up open and closed, accounts.

use miggidns_api::types::{
    InstanceInfo, InstanceSettings, InstanceSettingsPatch, InstanceSetup, NewInvite, Register,
};
use miggidns_e2e::{ControlPlane, Instance, PASSWORD, Session, TestDb, api_error};

const INVITE_ONLY: &str = "Sign-up is by invitation only.";
const BAD_INVITE: &str = "This invite is invalid, used or expired. Ask for a new one.";

#[tokio::test(flavor = "multi_thread")]
async fn set_up_once() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let anon = cp.client();
    assert_eq!(
        anon.instance_info().await.unwrap(),
        InstanceInfo {
            setup_required: true,
            registration_open: false
        }
    );

    let instance = Instance::set_up(&cp).await;
    let admin = instance.admin.user();
    assert!(admin.instance_admin, "{admin:?}");
    assert!(admin.email_verified_at.is_some(), "{admin:?}");
    assert_eq!(admin.name, "Admin");
    assert_eq!(instance.account.owner.as_ref(), Some(admin));
    assert_eq!(
        anon.instance_info().await.unwrap(),
        InstanceInfo {
            setup_required: false,
            registration_open: false
        }
    );

    // A second setup is refused, logged in or not, and changes nothing.
    let again = InstanceSetup {
        email: "other@e2e.test".into(),
        password: PASSWORD.into(),
        name: "Other".into(),
    };
    assert_eq!(api_error(anon.setup_instance(&again).await).0, 400);
    assert_eq!(
        api_error(instance.admin.client.setup_instance(&again).await).0,
        400
    );
    assert_eq!(
        api_error(anon.login("other@e2e.test", PASSWORD).await).0,
        401
    );

    // Survives a restart: the instance is in the database, not in memory.
    let mut cp = cp;
    cp.restart().await;
    assert!(!cp.client().instance_info().await.unwrap().setup_required);
    assert_eq!(instance.admin.client.me().await.unwrap(), *admin);
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_up_with_an_invite_while_closed() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let anon = cp.client();

    let no_invite = Register {
        email: "walk-in@e2e.test".into(),
        password: PASSWORD.into(),
        name: "Walk-in".into(),
        invite: String::new(),
    };
    assert_eq!(
        api_error(anon.register(&no_invite).await),
        (403, INVITE_ONLY.into())
    );

    // An invite for the address: the user is verified and may log in.
    let invite = instance
        .admin
        .client
        .create_invite(&NewInvite {
            email: "bea@e2e.test".into(),
        })
        .await
        .unwrap();
    assert_eq!(invite.invite.email, "bea@e2e.test");
    assert!(
        invite.mail_error.is_none(),
        "no SMTP: the mail goes to the log"
    );
    assert_eq!(
        invite.invite.created_by.as_ref().map(|u| &u.id),
        Some(&instance.admin.user().id)
    );
    let token = invite.token().unwrap().to_owned();
    assert_eq!(
        anon.check_invite(&token).await.unwrap().email,
        "bea@e2e.test"
    );

    // The address in the invite wins over the one in the sign-up.
    let registered = anon
        .register(&Register {
            email: "someone-else@e2e.test".into(),
            password: PASSWORD.into(),
            name: "Bea".into(),
            invite: token.clone(),
        })
        .await
        .unwrap();
    assert!(registered.verified);
    let bea = Session::log_in(&anon, "bea@e2e.test").await;
    assert!(!bea.user().instance_admin);
    assert!(bea.user().email_verified_at.is_some());

    // Used up.
    let reuse = Register {
        email: "carl@e2e.test".into(),
        invite: token.clone(),
        ..no_invite.clone()
    };
    assert_eq!(
        api_error(anon.register(&reuse).await),
        (400, BAD_INVITE.into())
    );
    assert_eq!(
        api_error(anon.check_invite(&token).await),
        (400, BAD_INVITE.into())
    );
    let listed = instance.admin.client.list_invites().await.unwrap();
    let used = listed.iter().find(|i| i.id == invite.invite.id).unwrap();
    assert!(used.used_at.is_some(), "{used:?}");
    assert_eq!(used.used_by.as_ref().map(|u| &u.id), Some(&bea.user().id));

    // A new user has no account until they make one; it is theirs only.
    assert!(bea.client.list_accounts().await.unwrap().is_empty());
    bea.client.create_account("Bea's").await.unwrap();
    let accounts = bea.client.list_accounts().await.unwrap();
    assert_eq!(accounts.len(), 1, "{accounts:?}");
    assert_eq!(accounts[0].name, "Bea's");
    assert_eq!(accounts[0].owner.as_ref().unwrap().id, bea.user().id);
    assert_eq!(
        api_error(instance.admin.client.get_account(&accounts[0].id).await).0,
        403
    );
    assert_eq!(
        api_error(bea.client.get_account(&instance.account.id).await).0,
        403
    );
    assert_eq!(
        instance.admin.client.list_accounts().await.unwrap().len(),
        1
    );

    // Instance settings and invites are for instance admins only.
    assert_eq!(api_error(bea.client.instance_settings().await).0, 403);
    assert_eq!(api_error(bea.client.list_invites().await).0, 403);
    let by_bea = bea
        .client
        .create_invite(&NewInvite {
            email: "dan@e2e.test".into(),
        })
        .await;
    assert_eq!(api_error(by_bea).0, 403);
    assert_eq!(api_error(anon.list_invites().await).0, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn link_invites() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.admin.client;
    let anon = cp.client();

    // A link without an address: anyone may use it, but must confirm the
    // address before logging in.
    let link = admin.create_invite(&NewInvite::default()).await.unwrap();
    assert_eq!(link.invite.email, "");
    assert_eq!(
        anon.check_invite(link.token().unwrap())
            .await
            .unwrap()
            .email,
        ""
    );
    let registered = anon
        .register(&Register {
            email: "eve@e2e.test".into(),
            password: PASSWORD.into(),
            name: "Eve".into(),
            invite: link.token().unwrap().into(),
        })
        .await
        .unwrap();
    assert!(!registered.verified);
    assert_eq!(api_error(anon.login("eve@e2e.test", PASSWORD).await).0, 403);

    // No invite for an address that has a user.
    let taken = admin
        .create_invite(&NewInvite {
            email: "admin@e2e.test".into(),
        })
        .await;
    assert_eq!(
        api_error(taken),
        (400, "A user with this email address exists already.".into())
    );

    // Deleted invites stop working.
    let doomed = admin
        .create_invite(&NewInvite {
            email: "fay@e2e.test".into(),
        })
        .await
        .unwrap();
    assert_eq!(admin.list_invites().await.unwrap().len(), 2);
    admin.delete_invite(&doomed.invite.id).await.unwrap();
    assert_eq!(
        api_error(admin.delete_invite(&doomed.invite.id).await),
        (404, "Invite not found".into())
    );
    assert_eq!(
        api_error(anon.check_invite(doomed.token().unwrap()).await),
        (400, BAD_INVITE.into())
    );
    let ids: Vec<String> = admin
        .list_invites()
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(ids, [link.invite.id]);
}

#[tokio::test(flavor = "multi_thread")]
async fn open_and_close_sign_up() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.admin.client;
    let anon = cp.client();
    let walk_in = |name: &str| Register {
        email: format!("{name}@e2e.test"),
        password: PASSWORD.into(),
        name: name.into(),
        invite: String::new(),
    };

    assert_eq!(
        admin.instance_settings().await.unwrap(),
        InstanceSettings {
            registration_open: false
        }
    );
    let open = InstanceSettingsPatch {
        registration_open: Some(true),
    };
    assert!(
        admin
            .update_instance_settings(&open)
            .await
            .unwrap()
            .registration_open
    );
    assert!(anon.instance_info().await.unwrap().registration_open);
    // An empty patch changes nothing.
    let unchanged = admin
        .update_instance_settings(&InstanceSettingsPatch::default())
        .await;
    assert!(unchanged.unwrap().registration_open);

    // Open: anyone signs up, but must confirm the address first.
    assert!(!anon.register(&walk_in("gus")).await.unwrap().verified);
    assert_eq!(api_error(anon.login("gus@e2e.test", PASSWORD).await).0, 403);
    assert_eq!(api_error(anon.register(&walk_in("gus")).await).0, 400);

    let close = InstanceSettingsPatch {
        registration_open: Some(false),
    };
    assert!(
        !admin
            .update_instance_settings(&close)
            .await
            .unwrap()
            .registration_open
    );
    assert_eq!(
        api_error(anon.register(&walk_in("hal")).await),
        (403, INVITE_ONLY.into())
    );
}
