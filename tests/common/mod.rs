#![allow(dead_code)]

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::prelude::*;
use laravel::time::Timestamp;
use laravel_passkey::{PasskeyAuthenticatable, PasskeysServiceProvider};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_cbor_2::Value as Cbor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

laravel::db::migrations!(pub(crate) fn test_migrations = "tests/database/migrations");

pub const ORIGIN: &str = "http://localhost";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl PasskeyAuthenticatable for User {}

pub fn configure() -> ApplicationBuilder {
    configure_with(PasskeysServiceProvider::<User>::new())
}

pub fn configure_with(provider: PasskeysServiceProvider<User>) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DATABASE_URL", "sqlite::memory:"),
            ("APP_URL", ORIGIN),
            ("APP_KEY", "base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10="),
        ])
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
        })
        .with_migrations(test_migrations())
        .refresh_database()
}

pub fn create_app() -> Application {
    configure().create()
}

pub async fn create_user(name: &str, email: &str) -> laravel::Result<User> {
    create!(User {
        name: name,
        email: email,
        password: "password",
    })
    .await
}

/// The session of a user who confirmed their password just now.
pub fn confirmed() -> Value {
    json!({ "auth": { "password_confirmed_at": laravel::now().timestamp().as_second() } })
}

/// A software authenticator with one P-256 credential, which answers WebAuthn ceremonies as a
/// browser and a platform authenticator would, in the JSON the `@laravel/passkeys` client posts.
pub struct Authenticator {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    pub counter: u32,
    pub aaguid: [u8; 16],
    pub user_handle: Option<Vec<u8>>,
}

impl Authenticator {
    pub fn new(seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32].into()).expect("a valid P-256 scalar");

        Self {
            key,
            credential_id: vec![seed; 16],
            counter: 0,
            // Apple Passwords...
            aaguid: hex_aaguid("fbfc3007-154e-4ecc-8c0b-6e020557d7bd"),
            user_handle: None,
        }
    }

    /// The credential ID, base64url-encoded.
    pub fn id(&self) -> String {
        encode(&self.credential_id)
    }

    /// Answers `navigator.credentials.create()` for the browser-facing `options`.
    pub fn register(&mut self, options: &Value) -> Value {
        let rp_id = options["rp"]["id"].as_str().expect("an RP ID");
        let user_id = options["user"]["id"].as_str().expect("a user ID");
        self.user_handle = Some(URL_SAFE_NO_PAD.decode(user_id).expect("a base64url user ID"));

        let client_data = json!({
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string();

        let point = self.key.verifying_key().to_encoded_point(false);
        let cose_key = Cbor::Map(BTreeMap::from([
            (Cbor::Integer(1), Cbor::Integer(2)),
            (Cbor::Integer(3), Cbor::Integer(-7)),
            (Cbor::Integer(-1), Cbor::Integer(1)),
            (Cbor::Integer(-2), Cbor::Bytes(point.x().expect("x").to_vec())),
            (Cbor::Integer(-3), Cbor::Bytes(point.y().expect("y").to_vec())),
        ]));

        let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        // User present, user verified, attested credential data...
        auth_data.push(0x01 | 0x04 | 0x40);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());
        auth_data.extend_from_slice(&self.aaguid);
        auth_data.extend_from_slice(
            &u16::try_from(self.credential_id.len())
                .expect("a short ID")
                .to_be_bytes(),
        );
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&serde_cbor_2::to_vec(&cose_key).expect("a COSE key"));

        let attestation_object = Cbor::Map(BTreeMap::from([
            (Cbor::Text("fmt".to_owned()), Cbor::Text("none".to_owned())),
            (Cbor::Text("attStmt".to_owned()), Cbor::Map(BTreeMap::new())),
            (Cbor::Text("authData".to_owned()), Cbor::Bytes(auth_data)),
        ]));

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": encode(client_data.as_bytes()),
                "attestationObject": encode(&serde_cbor_2::to_vec(&attestation_object).expect("an attestation")),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
    }

    /// Answers `navigator.credentials.get()` for the browser-facing `options`.
    pub fn assert(&mut self, options: &Value) -> Value {
        self.counter += 1;

        let rp_id = options["rpId"].as_str().expect("an RP ID");
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": options["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        })
        .to_string();

        let mut auth_data = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth_data.push(0x01 | 0x04);
        auth_data.extend_from_slice(&self.counter.to_be_bytes());

        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature: Signature = self.key.sign(&signed);

        json!({
            "id": self.id(),
            "rawId": self.id(),
            "type": "public-key",
            "response": {
                "clientDataJSON": encode(client_data.as_bytes()),
                "authenticatorData": encode(&auth_data),
                "signature": encode(signature.to_der().as_bytes()),
                "userHandle": self.user_handle.as_deref().map(encode),
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
    }
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn hex_aaguid(uuid: &str) -> [u8; 16] {
    let hex: String = uuid.chars().filter(|char| *char != '-').collect();
    let mut aaguid = [0; 16];
    for (index, byte) in aaguid.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex");
    }
    aaguid
}
