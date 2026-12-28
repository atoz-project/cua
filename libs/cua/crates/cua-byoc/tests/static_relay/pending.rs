// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cua AI, Inc.

use super::*;

#[tokio::test]
async fn pending_write_error_releases_prepared_join_before_provision() {
    for mode in [RelayMode::Account, RelayMode::Static] {
        let dir = tempfile::tempdir().unwrap();
        let relay = FakeRelay::start().await;
        relay.add_account("acct-token", "user-1", Some("ada@example.com"));
        relay.add_static_token("static-relay-secret-987654");
        let fake = FakeProvider::new("aws", Tier::Vm);
        let sandboxes = cua_byoc::install_with(
            Sandboxes::builder().state_dir(dir.path().join("sandboxes")),
            dir.path(),
            vec![fake.clone()],
            RelayAccess::new(
                relay.url.clone(),
                Arc::new(cua_host::relay::StaticToken("acct-token".into())),
            ),
        )
        .build();
        sandboxes
            .clouds()
            .unwrap()
            .connect(
                &Target {
                    provider: "aws".into(),
                    relay_url: Some(relay.url.clone()),
                    relay_mode: Some(mode),
                    relay_token: (mode == RelayMode::Static)
                        .then(|| "static-relay-secret-987654".into()),
                    ..Default::default()
                },
                false,
                None,
            )
            .await
            .unwrap();
        let store = cua_byoc::Store::new(dir.path());
        store.owner_id().unwrap();
        // Reads still work, but the first pending write cannot replace its sidecar.
        std::fs::create_dir(store.path().with_file_name("provenance.json")).unwrap();
        let err = sandboxes
            .create(create_opts("aws", "failed-write"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        assert!(fake.account.lock().unwrap().specs.is_empty());
        assert!(store.resources().unwrap().is_empty());
        let client = cua_host::RelayClient::new(&relay.url).unwrap();
        assert_eq!(
            relay.register_calls(),
            usize::from(mode == RelayMode::Account)
        );
        assert!(client.machines("acct-token").await.unwrap().is_empty());
        assert_eq!(store_secret(dir.path(), "byoc-env-tokens-aws"), None);
    }
}
