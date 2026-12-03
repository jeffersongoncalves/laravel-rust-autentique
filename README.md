![Laravel Rust Autentique](banners/laravel-rust-autentique.png)

# Laravel Rust Autentique

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-autentique?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-autentique/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-autentique/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-autentique/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-autentique?style=flat-square)](LICENSE.md)

[Autentique](https://www.autentique.com.br) (Brazilian e-signature) GraphQL client for [Laravel for Rust](https://laravel.com/rust): account, documents (with file upload), signers, signature links and folders, plus webhook signature verification and event parsing. Built on the framework's HTTP client — `laravel::http::client::fake()` works in your tests.

Rust port of [jeffersongoncalves/laravel-autentique](https://github.com/jeffersongoncalves/laravel-autentique). The PHP package's database models and queued jobs aren't part of this crate. Store what you need from the webhook events yourself.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-autentique = { git = "https://github.com/jeffersongoncalves/laravel-rust-autentique" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_autentique::AutentiqueServiceProvider);
    })
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `AUTENTIQUE_TOKEN` | — | API token |
| `AUTENTIQUE_URL` | `https://api.autentique.com.br/v2/graphql` | |
| `AUTENTIQUE_SANDBOX` | `false` | Create documents as sandbox and list sandbox ones |
| `AUTENTIQUE_WEBHOOK_SECRET` | — | HMAC secret for `verify_webhook` |

## Usage

```rust
use laravel::container::Inject;
use laravel::http::client::Attachment;
use laravel_rust_autentique::{Autentique, AutentiqueError};
use serde_json::json;

async fn example(autentique: Inject<Autentique>) -> Result<(), AutentiqueError> {
    let doc = autentique
        .create_document(
            json!({ "name": "Service contract" }),
            json!([{ "email": "ada@acme.com", "action": "SIGN" }]),
            Attachment::from_path("storage/app/contract.pdf"),
            None,
        )
        .await?;
    let id = doc["id"].as_str().unwrap_or_default();

    autentique.document(id).await?;
    autentique.documents(1, 60).await?;
    let signer = autentique.create_signer(id, json!({ "email": "bob@acme.com", "action": "SIGN" })).await?;
    autentique.create_link_to_signature(signer["public_id"].as_str().unwrap_or_default()).await?;
    autentique.create_folder("Contracts", None).await?;
    autentique.query("query { me { id } }", json!({})).await?; // anything else
    Ok(())
}
```

Errors:

- `Config`: no token is set.
- `Api { status, message, errors }`: an HTTP failure or GraphQL `errors`. `error.validation()` maps each field to its messages.
- `RateLimit { retry_after }`: HTTP 429. The API allows 60 requests per minute.
- `Http`: the request itself failed.

## Webhooks

```rust
use laravel_rust_autentique::WebhookEvent;

// in your POST route handler, with the raw body and the X-Autentique-Signature header:
if !autentique.verify_webhook(&body, signature) {
    return 403;
}
let Some(event) = WebhookEvent::parse(&body) else { return 400 };
match event.kind() {
    Some("document.finished") => { /* event.object()["id"] */ }
    Some(kind) if kind.starts_with("signature.") => { /* event.object()["public_id"] */ }
    _ => {}
}
```

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
