use hmac::{Hmac, KeyInit, Mac};
use laravel::Application;
use laravel::config::Env;
use laravel::http::client::{self, Attachment};
use laravel_rust_autentique::{
    Autentique, AutentiqueConfig, AutentiqueError, WebhookEvent, verify_webhook,
};
use serde_json::{Value, json};
use sha2::Sha256;

fn autentique(sandbox: bool) -> Autentique {
    Autentique::new(AutentiqueConfig {
        token: "tok".into(),
        sandbox,
        webhook_secret: Some("shh".into()),
        ..AutentiqueConfig::default()
    })
}

fn app() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[tokio::test]
async fn queries_send_graphql_and_return_the_field() {
    app()
        .scope(async || {
            let http = client::fake().with(
                "*",
                json!({ "data": { "documents": { "total": 1, "data": [] }, "deleteDocument": true } }),
            );
            let a = autentique(true);

            let docs = a.documents(2, 10).await.unwrap();
            assert_eq!(docs["total"], 1);
            assert!(a.delete_document("d\"1").await.unwrap());

            let sent = http.sent();
            assert_eq!(sent[0].url(), "https://api.autentique.com.br/v2/graphql");
            assert_eq!(sent[0].header("authorization"), Some("Bearer tok"));
            let body: Value = sent[0].json().unwrap();
            let query = body["query"].as_str().unwrap();
            assert!(query.contains("documents(limit: 10, page: 2, showSandbox: true)"));
            let delete: Value = sent[1].json().unwrap();
            assert_eq!(delete["query"], "mutation { deleteDocument(id: \"d\\\"1\") }");
        })
        .await;
}

#[tokio::test]
async fn create_document_is_a_multipart_upload() {
    app()
        .scope(async || {
            let http = client::fake().with(
                "*",
                json!({ "data": { "createDocument": { "id": "doc1" } } }),
            );
            let doc = autentique(false)
                .create_document(
                    json!({ "name": "Contract" }),
                    json!([{ "email": "a@b.c", "action": "SIGN" }]),
                    Attachment::from_data(b"%PDF".to_vec(), "contract.pdf"),
                    Some("f1"),
                )
                .await
                .unwrap();
            assert_eq!(doc["id"], "doc1");
            let sent = http.sent();
            assert!(
                sent[0]
                    .header("content-type")
                    .unwrap()
                    .starts_with("multipart/form-data")
            );
        })
        .await;
}

#[tokio::test]
async fn graphql_errors_rate_limits_and_missing_token() {
    app()
        .scope(async || {
            let _http = client::fake()
                .with(
                    "https://api.autentique.com.br/*",
                    json!({ "errors": [{ "message": "Invalid", "extensions": { "validation": { "signers.0.email": ["bad email"] } } }] }),
                )
                .with(
                    "https://limited.test/*",
                    client::response().status(429).header("Retry-After", "7"),
                );
            let error = autentique(false).me().await.unwrap_err();
            assert!(matches!(&error, AutentiqueError::Api { message, .. } if message == "Invalid"));
            assert_eq!(error.validation()["signers.0.email"], json!(["bad email"]));

            let limited = Autentique::new(AutentiqueConfig {
                token: "t".into(),
                url: "https://limited.test/graphql".into(),
                ..AutentiqueConfig::default()
            });
            assert!(matches!(limited.me().await, Err(AutentiqueError::RateLimit { retry_after: 7 })));
            assert!(matches!(Autentique::default().me().await, Err(AutentiqueError::Config(_))));
        })
        .await;
}

#[test]
fn webhook_signature_and_event() {
    let body =
        br#"{"event":{"id":"evt_1","type":"document.finished","data":{"object":{"id":"doc1"}}}}"#;
    let mut mac = Hmac::<Sha256>::new_from_slice(b"shh").unwrap();
    mac.update(body);
    let signature = hex::encode(mac.finalize().into_bytes());

    assert!(verify_webhook(body, &signature, "shh"));
    assert!(!verify_webhook(body, &signature, "other"));
    assert!(!verify_webhook(body, "zz", "shh"));
    assert!(autentique(false).verify_webhook(body, &signature));
    assert!(!Autentique::default().verify_webhook(body, &signature));

    let event = WebhookEvent::parse(body).unwrap();
    assert_eq!(event.id(), "evt_1");
    assert_eq!(event.kind(), Some("document.finished"));
    assert_eq!(event.object()["id"], "doc1");
    assert!(WebhookEvent::parse(b"{}").is_none());
}
