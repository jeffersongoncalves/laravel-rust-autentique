//! Autentique (Brazilian e-signature) GraphQL client for Laravel for Rust: account, documents
//! (with multipart upload), signers, signature links and folders, plus webhook signature
//! verification and event parsing.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::client::{self, Attachment, PendingRequest};
use serde_json::{Value, json};
use sha2::Sha256;

pub const DOCUMENT_FIELDS: &str = "id name refusable sortable sandbox created_at files { original signed pades } signatures { public_id name email created_at action { name } link { short_link } user { id name email } viewed { created_at } signed { created_at } rejected { created_at } }";
pub const SIGNER_FIELDS: &str =
    "public_id name email delivery_method created_at action { name } link { id short_link }";
pub const FOLDER_FIELDS: &str = "id name type path created_at";

/// Package config, read from `AUTENTIQUE_*` env vars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutentiqueConfig {
    /// `AUTENTIQUE_TOKEN`.
    pub token: String,
    /// `AUTENTIQUE_URL`, default `https://api.autentique.com.br/v2/graphql`.
    pub url: String,
    /// Create documents as sandbox and list sandbox ones. `AUTENTIQUE_SANDBOX`.
    pub sandbox: bool,
    /// HMAC secret for [`verify_webhook`]. `AUTENTIQUE_WEBHOOK_SECRET`.
    pub webhook_secret: Option<String>,
}

impl Default for AutentiqueConfig {
    fn default() -> Self {
        Self {
            token: String::new(),
            url: "https://api.autentique.com.br/v2/graphql".into(),
            sandbox: false,
            webhook_secret: None,
        }
    }
}

/// A failed call.
#[derive(Debug)]
pub enum AutentiqueError {
    /// Missing token.
    Config(String),
    /// HTTP failure or GraphQL `errors` (kept raw for [`AutentiqueError::validation`]).
    Api {
        status: u16,
        message: String,
        errors: Value,
    },
    /// HTTP 429; retry after this many seconds (the API allows 60 requests/minute).
    RateLimit {
        retry_after: u64,
    },
    Http(client::Error),
}

impl AutentiqueError {
    /// Field → messages from `errors[].extensions.validation`.
    #[must_use]
    pub fn validation(&self) -> serde_json::Map<String, Value> {
        let mut out = serde_json::Map::new();
        if let Self::Api { errors, .. } = self {
            for error in errors.as_array().into_iter().flatten() {
                for (field, messages) in error["extensions"]["validation"]
                    .as_object()
                    .into_iter()
                    .flatten()
                {
                    let list = out.entry(field.clone()).or_insert_with(|| json!([]));
                    let messages = match messages {
                        Value::Array(items) => items.clone(),
                        other => vec![other.clone()],
                    };
                    if let Some(list) = list.as_array_mut() {
                        list.extend(messages);
                    }
                }
            }
        }
        out
    }
}

impl fmt::Display for AutentiqueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => f.write_str(message),
            Self::Api { message, .. } => write!(f, "Autentique error: {message}"),
            Self::RateLimit { retry_after } => {
                write!(f, "Autentique rate limit reached, retry in {retry_after}s.")
            }
            Self::Http(error) => write!(f, "Autentique request failed: {error}"),
        }
    }
}

impl std::error::Error for AutentiqueError {}

pub type Result<T> = std::result::Result<T, AutentiqueError>;

/// JSON-encode a value as a GraphQL literal (strings, numbers, lists).
fn literal(value: impl serde::Serialize) -> String {
    serde_json::to_string(&value).unwrap_or_else(|_| "null".into())
}

/// Autentique client.
#[derive(Debug, Clone, Default)]
pub struct Autentique {
    config: AutentiqueConfig,
}

#[allow(clippy::missing_errors_doc)]
impl Autentique {
    #[must_use]
    pub fn new(config: AutentiqueConfig) -> Self {
        Self { config }
    }

    fn http(&self) -> Result<PendingRequest> {
        if self.config.token.is_empty() {
            return Err(AutentiqueError::Config(
                "Autentique token is not configured (AUTENTIQUE_TOKEN).".into(),
            ));
        }
        Ok(PendingRequest::new()
            .token(&self.config.token)
            .accept_json())
    }

    async fn send(request: PendingRequest) -> Result<Value> {
        let response = request.send().await.map_err(AutentiqueError::Http)?;
        let status = response.status().as_u16();
        if status == 429 {
            let retry_after = response
                .header("retry-after")
                .and_then(|v| v.parse().ok())
                .filter(|s| *s > 0)
                .unwrap_or(60);
            return Err(AutentiqueError::RateLimit { retry_after });
        }
        let body: Value = response.json().unwrap_or(Value::Null);
        if response.failed() || !body["errors"].is_null() {
            let message = body["errors"][0]["message"]
                .as_str()
                .or_else(|| body["message"].as_str())
                .map_or_else(
                    || format!("Autentique request failed with status {status}."),
                    str::to_owned,
                );
            return Err(AutentiqueError::Api {
                status,
                message,
                errors: body["errors"].clone(),
            });
        }
        Ok(body["data"].clone())
    }

    /// Run any query or mutation; returns `data`.
    pub async fn query(&self, query: &str, variables: Value) -> Result<Value> {
        let variables = if variables.is_null() {
            json!({})
        } else {
            variables
        };
        let request = self
            .http()?
            .post(&self.config.url)
            .json(json!({ "query": query, "variables": variables }));
        Self::send(request).await
    }

    async fn fetch(&self, field: &str, query: &str, variables: Value) -> Result<Value> {
        Ok(self.query(query, variables).await?[field].clone())
    }

    async fn mutate(&self, field: &str, arguments: &str) -> Result<bool> {
        let data = self
            .query(&format!("mutation {{ {field}({arguments}) }}"), Value::Null)
            .await?;
        Ok(data[field].as_bool().unwrap_or(false))
    }

    pub async fn me(&self) -> Result<Value> {
        self.fetch("me", "query { me { id name email phone cpf cnpj birthday subscription { has_premium_features documents credits } organization { id uuid name cnpj } } }", Value::Null).await
    }

    pub async fn document(&self, id: &str) -> Result<Value> {
        let q = format!(
            "query {{ document(id: {}) {{ {DOCUMENT_FIELDS} }} }}",
            literal(id)
        );
        self.fetch("document", &q, Value::Null).await
    }

    /// `{ total, data: [...] }`.
    pub async fn documents(&self, page: u32, limit: u32) -> Result<Value> {
        let sandbox = if self.config.sandbox {
            ", showSandbox: true"
        } else {
            ""
        };
        let q = format!(
            "query {{ documents(limit: {limit}, page: {page}{sandbox}) {{ total data {{ {DOCUMENT_FIELDS} }} }} }}"
        );
        self.fetch("documents", &q, Value::Null).await
    }

    /// Create a document from a file (GraphQL multipart upload).
    pub async fn create_document(
        &self,
        document: Value,
        signers: Value,
        file: Attachment,
        folder_id: Option<&str>,
    ) -> Result<Value> {
        let mut arguments = String::from("document: $document, signers: $signers, file: $file");
        if self.config.sandbox {
            arguments.push_str(", sandbox: true");
        }
        if let Some(folder) = folder_id {
            arguments.push_str(&format!(", folder_id: {}", literal(folder)));
        }
        let operations = json!({
            "query": format!("mutation CreateDocumentMutation($document: DocumentInput!, $signers: [SignerInput!]!, $file: Upload!) {{ createDocument({arguments}) {{ {DOCUMENT_FIELDS} }} }}"),
            "variables": { "document": document, "signers": signers, "file": null },
        });
        let request = self
            .http()?
            .post(&self.config.url)
            .form([
                ("operations", operations.to_string()),
                ("map", json!({ "file": ["variables.file"] }).to_string()),
            ])
            .attach("file", file);
        Ok(Self::send(request).await?["createDocument"].clone())
    }

    pub async fn update_document(&self, id: &str, document: Value) -> Result<Value> {
        self.fetch(
            "updateDocument",
            "mutation UpdateDocument($id: UUID!, $document: UpdateDocumentInput!) { updateDocument(id: $id, document: $document) { id name message reminder refusable sortable deadline_at created_at } }",
            json!({ "id": id, "document": document }),
        )
        .await
    }

    pub async fn delete_document(&self, id: &str) -> Result<bool> {
        self.mutate("deleteDocument", &format!("id: {}", literal(id)))
            .await
    }

    pub async fn sign_document(&self, id: &str) -> Result<bool> {
        self.mutate("signDocument", &format!("id: {}", literal(id)))
            .await
    }

    pub async fn move_document_to_folder(
        &self,
        document_id: &str,
        folder_id: Option<&str>,
    ) -> Result<bool> {
        let args = format!(
            "document_id: {}, folder_id: {}",
            literal(document_id),
            literal(folder_id)
        );
        self.mutate("moveDocumentToFolder", &args).await
    }

    pub async fn create_signer(&self, document_id: &str, signer: Value) -> Result<Value> {
        let q = format!(
            "mutation CreateSigner($document_id: UUID!, $signer: SignerInput!) {{ createSigner(document_id: $document_id, signer: $signer) {{ {SIGNER_FIELDS} }} }}"
        );
        self.fetch(
            "createSigner",
            &q,
            json!({ "document_id": document_id, "signer": signer }),
        )
        .await
    }

    pub async fn delete_signer(&self, document_id: &str, public_id: &str) -> Result<bool> {
        let args = format!(
            "public_id: {}, document_id: {}",
            literal(public_id),
            literal(document_id)
        );
        self.mutate("deleteSigner", &args).await
    }

    pub async fn resend_signatures(&self, public_ids: &[&str]) -> Result<bool> {
        self.mutate(
            "resendSignatures",
            &format!("public_ids: {}", literal(public_ids)),
        )
        .await
    }

    /// A short signing link for one signer.
    pub async fn create_link_to_signature(&self, public_id: &str) -> Result<String> {
        let q = format!(
            "mutation {{ createLinkToSignature(public_id: {}) {{ short_link }} }}",
            literal(public_id)
        );
        let link = self.fetch("createLinkToSignature", &q, Value::Null).await?;
        Ok(link["short_link"].as_str().unwrap_or_default().to_owned())
    }

    pub async fn folders(&self, page: u32, limit: u32) -> Result<Value> {
        let q = format!(
            "query {{ folders(limit: {limit}, page: {page}) {{ total data {{ {FOLDER_FIELDS} }} }} }}"
        );
        self.fetch("folders", &q, Value::Null).await
    }

    pub async fn folder(&self, id: &str) -> Result<Value> {
        let q = format!(
            "query {{ folder(id: {}) {{ {FOLDER_FIELDS} }} }}",
            literal(id)
        );
        self.fetch("folder", &q, Value::Null).await
    }

    pub async fn create_folder(&self, name: &str, parent_id: Option<&str>) -> Result<Value> {
        let q = format!(
            "mutation CreateFolder($parentId: UUID, $folder: FolderInput!) {{ createFolder(parent_id: $parentId, folder: $folder) {{ {FOLDER_FIELDS} }} }}"
        );
        self.fetch(
            "createFolder",
            &q,
            json!({ "parentId": parent_id, "folder": { "name": name } }),
        )
        .await
    }

    pub async fn delete_folder(&self, id: &str) -> Result<bool> {
        self.mutate("deleteFolder", &format!("id: {}", literal(id)))
            .await
    }

    pub async fn documents_by_folder(
        &self,
        folder_id: &str,
        page: u32,
        limit: u32,
    ) -> Result<Value> {
        let q = format!(
            "query {{ documentsByFolder(folder_id: {}, limit: {limit}, page: {page}) {{ total data {{ {DOCUMENT_FIELDS} }} }} }}",
            literal(folder_id)
        );
        self.fetch("documentsByFolder", &q, Value::Null).await
    }

    /// Verify an `X-Autentique-Signature` header against the configured webhook secret.
    #[must_use]
    pub fn verify_webhook(&self, body: &[u8], signature: &str) -> bool {
        self.config
            .webhook_secret
            .as_deref()
            .is_some_and(|secret| verify_webhook(body, signature, secret))
    }
}

/// `hex(hmac_sha256(body, secret)) == signature`, compared in constant time.
#[must_use]
pub fn verify_webhook(body: &[u8], signature: &str, secret: &str) -> bool {
    let (Ok(expected), Ok(mut mac)) = (
        hex::decode(signature.trim()),
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()),
    ) else {
        return false;
    };
    if secret.is_empty() {
        return false;
    }
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

/// A decoded webhook payload.
#[derive(Debug, Clone)]
pub struct WebhookEvent(pub Value);

impl WebhookEvent {
    /// Parse a webhook body; `None` without an `event.id`.
    #[must_use]
    pub fn parse(body: &[u8]) -> Option<Self> {
        let payload: Value = serde_json::from_slice(body).ok()?;
        payload["event"]["id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
            .then_some(Self(payload))
    }

    #[must_use]
    pub fn id(&self) -> &str {
        self.0["event"]["id"].as_str().unwrap_or_default()
    }

    /// e.g. `document.finished`, `signature.accepted`.
    #[must_use]
    pub fn kind(&self) -> Option<&str> {
        self.0["event"]["type"].as_str()
    }

    /// The document/signature the event is about.
    #[must_use]
    pub fn object(&self) -> &Value {
        let data = &self.0["event"]["data"];
        if data["object"].is_object() {
            &data["object"]
        } else {
            data
        }
    }

    #[must_use]
    pub fn previous_attributes(&self) -> &Value {
        let nested = &self.0["event"]["data"]["previous_attributes"];
        if nested.is_null() {
            &self.0["event"]["previous_attributes"]
        } else {
            nested
        }
    }
}

/// Reads `AUTENTIQUE_*` env vars and registers a shared [`Autentique`] client.
pub struct AutentiqueServiceProvider;

impl ServiceProvider for AutentiqueServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(AutentiqueConfig {
            token: env.get("AUTENTIQUE_TOKEN").unwrap_or_default(),
            url: env
                .get("AUTENTIQUE_URL")
                .unwrap_or_else(|| AutentiqueConfig::default().url),
            sandbox: env.get("AUTENTIQUE_SANDBOX").unwrap_or(false),
            webhook_secret: env
                .get::<String>("AUTENTIQUE_WEBHOOK_SECRET")
                .filter(|s| !s.is_empty()),
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<AutentiqueConfig>().clone();
        app.instance(Autentique::new(config));
    }
}
