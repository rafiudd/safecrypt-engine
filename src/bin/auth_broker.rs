//! Auth-broker demo for nCryptor v2 per-user file sharing.
//!
//! Architecture (matches docs/SSO_TPM_SHARING.md):
//!
//!   Broker (online)                      Device (per user, holds priv key)
//!   ┌──────────────────────┐             ┌────────────────────────────────┐
//!   │ ECDSA P-256 signing key  │ pubkey ───→ │ Verifies ticket sigs locally   │
//!   │ JWT secret (HMAC)    │             │ Owns UserKeyBundle (TPM-sealed)│
//!   │ Public-key directory │             │ Caches OfflineTicket (TPM blob)│
//!   │ Revocation lists     │             │ Decrypts .nc fully on-device   │
//!   └──────────────────────┘             └────────────────────────────────┘
//!         issues short-lived OfflineTicket signed by Ed25519
//!
//! The broker NEVER holds user private keys. It only signs tickets that
//! say "user X was in good standing at time T". Devices verify signatures
//! locally with the broker's public key (distributed at enrollment) and
//! perform all cryptographic unwrap operations themselves.
//!
//! In production each device's UserKeyBundle is sealed to its TPM. In this
//! demo it lives in-process on a Device struct, with offline tickets
//! persisted to disk as `tpm-token-<user>.json` to simulate TPM blobs.
//!
//! Run:
//!   cargo run --bin auth-broker                                    # short demo
//!   cargo run --bin auth-broker -- /path/to/file                   # full file demo

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey,
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING,
};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

use ncryptor_sample::stream;
use ncryptor_sample::v2::header::V2Header;
use ncryptor_sample::v2::keypair::{RecipientPublicKey, UserKeyBundle};
use ncryptor_sample::v2::recipient;

// ===========================================================================
// JWT
// ===========================================================================

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Claims {
    sub: String,
    role: String,
    exp: u64,
    iat: u64,
    jti: String,
}

// ===========================================================================
// PKCE
// ===========================================================================

struct PkceChallenge { verifier: String, challenge: String }

fn b64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::fill(&mut b).unwrap();
    b
}

fn random_b64(n: usize) -> String { b64url(&random_bytes(n)) }

impl PkceChallenge {
    fn new() -> Self {
        let verifier = random_b64(32);
        let h = digest::digest(&digest::SHA256, verifier.as_bytes());
        let challenge = b64url(h.as_ref());
        PkceChallenge { verifier, challenge }
    }
}

fn pkce_verify(challenge: &str, verifier: &str) -> bool {
    let h = digest::digest(&digest::SHA256, verifier.as_bytes());
    b64url(h.as_ref()) == challenge
}

// ===========================================================================
// Offline ticket — Ed25519 signed by broker, verified by device
// ===========================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OfflineTicket {
    sub: String,
    exp: u64,
    nonce: String,
    #[serde(with = "hex_bytes")]
    sig: Vec<u8>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(b: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        let mut h = String::with_capacity(b.len() * 2);
        for byte in b { h.push_str(&format!("{:02x}", byte)); }
        s.serialize_str(&h)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        (0..s.len()).step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i+2], 16).map_err(serde::de::Error::custom))
            .collect()
    }
}

fn ticket_signing_input(sub: &str, exp: u64, nonce: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(sub.len() + nonce.len() + 32);
    buf.extend_from_slice(sub.as_bytes());
    buf.push(b':');
    buf.extend_from_slice(exp.to_string().as_bytes());
    buf.push(b':');
    buf.extend_from_slice(nonce.as_bytes());
    buf
}

// ===========================================================================
// Broker (online): no private user keys, only public directory + signing key
// ===========================================================================

struct UserPublicRecord {
    role: String,
    pubkey: RecipientPublicKey,
}

fn clone_pub(p: &RecipientPublicKey) -> RecipientPublicKey {
    RecipientPublicKey {
        classical_public: p.classical_public.clone(),
        pqc_public_bytes: p.pqc_public_bytes.clone(),
        key_id: p.key_id,
    }
}

struct PendingAuth { sub: String, code_challenge: String, expires_at: u64 }

struct Broker {
    jwt_secret: Vec<u8>,
    signing_kp: EcdsaKeyPair,
    signing_pub: Vec<u8>,
    users: HashMap<String, UserPublicRecord>,
    auth_codes: HashMap<String, PendingAuth>,
    revoked_jti: HashSet<String>,
    revoked_users: HashSet<String>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

// ===========================================================================
// Ticket-TTL policy
// ===========================================================================

/// Default offline-ticket lifetime: 1 day.
/// Tune per use case:
///   • 1h    — high-security, willing to fail closed often
///   • 24h   — most enterprise office work (DEFAULT)
///   • 7d    — field workers, frequent disconnection
const DEFAULT_TICKET_TTL_SECS: u64 = 86_400;

/// Resolve the configured TTL.
/// Resolution order:
///   1. env var `SAFECRYPT_TICKET_TTL_SECS`
///   2. DEFAULT_TICKET_TTL_SECS (1 day)
fn configured_ticket_ttl() -> u64 {
    std::env::var("SAFECRYPT_TICKET_TTL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_TICKET_TTL_SECS)
}

impl Broker {
    fn new() -> Self {
        // ECDSA P-256 matches the AWS KMS key spec (ECC_NIST_P256 with
        // ECDSA_SHA_256) that the production broker uses for ticket
        // signing. In production the signing happens in KMS — the Rust
        // demo signs locally with a fresh keypair to keep the example
        // self-contained.
        let rng = rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("p256 gen");
        let signing_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .expect("p256 parse");
        let signing_pub = signing_kp.public_key().as_ref().to_vec();
        Broker {
            jwt_secret: random_bytes(32),
            signing_kp,
            signing_pub,
            users: HashMap::new(),
            auth_codes: HashMap::new(),
            revoked_jti: HashSet::new(),
            revoked_users: HashSet::new(),
        }
    }

    fn signing_pubkey(&self) -> &[u8] { &self.signing_pub }

    /// Devices register their public bundle with the broker at enrollment.
    fn enroll(&mut self, sub: &str, role: &str, pubkey: RecipientPublicKey) {
        self.users.insert(sub.to_string(), UserPublicRecord {
            role: role.to_string(),
            pubkey,
        });
    }

    fn user_pubkey(&self, sub: &str) -> Option<&RecipientPublicKey> {
        self.users.get(sub).map(|u| &u.pubkey)
    }

    // --- PKCE login: /authorize -> code, /token -> JWT ---

    fn authorize(&mut self, sub: &str, code_challenge: &str) -> Result<String, String> {
        if !self.users.contains_key(sub) {
            return Err(format!("unknown user '{sub}'"));
        }
        let code = random_b64(24);
        self.auth_codes.insert(code.clone(), PendingAuth {
            sub: sub.to_string(),
            code_challenge: code_challenge.to_string(),
            expires_at: now() + 60,
        });
        Ok(code)
    }

    fn token(&mut self, code: &str, code_verifier: &str) -> Result<String, String> {
        let pending = self.auth_codes.remove(code).ok_or("invalid or used code")?;
        if now() > pending.expires_at { return Err("code expired".into()); }
        if !pkce_verify(&pending.code_challenge, code_verifier) {
            return Err("PKCE verification failed".into());
        }
        let user = self.users.get(&pending.sub).ok_or("user vanished")?;
        let claims = Claims {
            sub: pending.sub,
            role: user.role.clone(),
            iat: now(),
            exp: now() + 3600,
            jti: random_b64(16),
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(&self.jwt_secret),
        ).map_err(|e| format!("jwt: {e}"))
    }

    fn validate_jwt(&self, token: &str) -> Result<Claims, String> {
        let mut v = Validation::new(Algorithm::HS256);
        v.leeway = 0;
        let data = decode::<Claims>(token, &DecodingKey::from_secret(&self.jwt_secret), &v)
            .map_err(|e| format!("jwt invalid: {e}"))?;
        let c = data.claims;
        if self.revoked_jti.contains(&c.jti) { return Err("session revoked".into()); }
        if self.revoked_users.contains(&c.sub) {
            return Err(format!("user '{}' is deprovisioned", c.sub));
        }
        Ok(c)
    }

    // --- Sharing: build a .nc file with hybrid recipient blocks ---

    fn share(&self, jwt: &str, plaintext: &[u8], recipients: &[&str]) -> Result<Vec<u8>, String> {
        let _ = self.validate_jwt(jwt)?;
        let mut pubs = Vec::new();
        for sub in recipients {
            if self.revoked_users.contains(*sub) {
                return Err(format!("recipient '{sub}' is deprovisioned"));
            }
            let p = self.user_pubkey(sub).ok_or_else(|| format!("unknown recipient '{sub}'"))?;
            pubs.push(clone_pub(p));
        }
        let (header, cek) = V2Header::create(&pubs, 0x02)?;
        let mut out = header.to_bytes()?;
        let mac_key = derive_mac_key(&cek);
        stream::encrypt_file_simple(plaintext, &mut out, &cek, &mac_key)?;
        Ok(out)
    }

    fn list_recipients(&self, nc_bytes: &[u8]) -> Result<Vec<String>, String> {
        let (header, _) = peek_header(nc_bytes)?;
        let mut by_kid: HashMap<[u8; 32], String> = HashMap::new();
        for (sub, u) in &self.users {
            by_kid.insert(u.pubkey.key_id, sub.clone());
        }
        Ok(header.recipients.iter()
            .map(|b| by_kid.get(&b.key_id).cloned().unwrap_or_else(|| "<unknown>".into()))
            .collect())
    }

    // --- Tickets: signed by broker, verified by device ---

    fn issue_ticket(&self, jwt: &str, ttl_secs: u64) -> Result<OfflineTicket, String> {
        let claims = self.validate_jwt(jwt)?;
        let exp = now() + ttl_secs;
        let nonce = random_b64(12);
        let msg = ticket_signing_input(&claims.sub, exp, &nonce);
        // ECDSA sign needs an RNG for the per-signature nonce (k).
        let rng = rand::SystemRandom::new();
        let sig = self.signing_kp.sign(&rng, &msg)
            .map_err(|e| format!("ecdsa sign: {e}"))?
            .as_ref()
            .to_vec();
        Ok(OfflineTicket { sub: claims.sub, exp, nonce, sig })
    }

    // --- Admin operations ---

    fn revoke_session(&mut self, admin_jwt: &str, jti: &str) -> Result<(), String> {
        let a = self.validate_jwt(admin_jwt)?;
        if a.role != "admin" { return Err("only admins can revoke".into()); }
        self.revoked_jti.insert(jti.to_string());
        Ok(())
    }

    fn revoke_user(&mut self, admin_jwt: &str, sub: &str) -> Result<(), String> {
        let a = self.validate_jwt(admin_jwt)?;
        if a.role != "admin" { return Err("only admins can revoke".into()); }
        self.revoked_users.insert(sub.to_string());
        Ok(())
    }
}

fn peek_header(data: &[u8]) -> Result<(V2Header, usize), String> {
    if data.len() < 22 || &data[..4] != b"NC02" {
        return Err("not an NC02 file".into());
    }
    let count = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 22;
    let mut blocks = Vec::with_capacity(count);
    for _ in 0..count {
        let (b, n) = recipient::RecipientBlock::from_bytes(&data[pos..])?;
        blocks.push(b);
        pos += n;
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&data[10..22]);
    Ok((V2Header {
        version: 0x0002,
        flags: data[8],
        content_nonce: nonce,
        recipients: blocks,
        cek: None,
    }, pos + 32))
}

fn derive_mac_key(cek: &[u8; 32]) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, cek);
    let tag = hmac::sign(&key, b"SafeSync-v2-MAC-Key");
    let mut mk = [0u8; 32];
    mk.copy_from_slice(&tag.as_ref()[..32]);
    mk
}

// ===========================================================================
// Device — holds the user's private key (TPM-sealed in production)
// ===========================================================================

struct Device {
    sub: String,
    keys: UserKeyBundle,
    /// Broker's Ed25519 public key, distributed at enrollment.
    broker_signing_pub: Vec<u8>,
    /// Path where this device persists its TPM-sealed offline ticket.
    tpm_token_path: PathBuf,
}

impl Device {
    fn new(sub: &str, broker_signing_pub: Vec<u8>, tpm_dir: &Path) -> Self {
        let keys = UserKeyBundle::generate().expect("keygen");
        let tpm_token_path = tpm_dir.join(format!("tpm-token-{sub}.json"));
        Device {
            sub: sub.to_string(),
            keys,
            broker_signing_pub,
            tpm_token_path,
        }
    }

    fn pubkey(&self) -> RecipientPublicKey { self.keys.public_bundle() }

    /// Verify ticket signature + freshness using only the broker's public key.
    /// This is purely local — works offline.
    fn verify_ticket(&self, t: &OfflineTicket) -> Result<(), String> {
        if t.sub != self.sub {
            return Err(format!("ticket for '{}' presented to '{}'", t.sub, self.sub));
        }
        if now() > t.exp {
            return Err(format!("ticket expired at {} (now {})", t.exp, now()));
        }
        let msg = ticket_signing_input(&t.sub, t.exp, &t.nonce);
        let pk = UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1, &self.broker_signing_pub);
        pk.verify(&msg, &t.sig).map_err(|_| "ticket signature invalid".to_string())
    }

    /// Decrypt a .nc file fully on-device. The broker is not involved in
    /// the cryptographic step — only its earlier signature on the ticket
    /// proves the user was authorized when issued.
    fn decrypt(&self, ticket: &OfflineTicket, nc_bytes: &[u8]) -> Result<Vec<u8>, String> {
        self.verify_ticket(ticket)?;
        let (header, header_size) = V2Header::from_bytes(nc_bytes, &self.keys)
            .map_err(|e| format!("not a recipient or unwrap failed: {e}"))?;
        let cek = header.cek.ok_or("CEK missing after unwrap")?;
        let mac_key = derive_mac_key(&cek);
        stream::decrypt_file(&nc_bytes[header_size..], &cek, &mac_key)
    }

    // --- Simulated TPM seal/unseal (real impl would use tpm2-tss / NCrypt) ---

    fn tpm_seal(&self, t: &OfflineTicket) {
        let json = serde_json::to_string_pretty(t).unwrap();
        std::fs::write(&self.tpm_token_path, json).unwrap();
    }

    fn tpm_unseal(&self) -> Option<OfflineTicket> {
        let bytes = std::fs::read(&self.tpm_token_path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    fn tpm_wipe(&self) {
        let _ = std::fs::remove_file(&self.tpm_token_path);
    }
}

// ===========================================================================
// Demo helpers
// ===========================================================================

fn login(broker: &mut Broker, sub: &str) -> String {
    let pkce = PkceChallenge::new();
    let code = broker.authorize(sub, &pkce.challenge).unwrap();
    broker.token(&code, &pkce.verifier).unwrap()
}

fn jti_of(jwt: &str) -> String {
    use base64::Engine;
    let payload = jwt.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["jti"].as_str().unwrap().to_string()
}

fn step(n: u32, t: &str) { println!("\n──── Step {n}: {t} ────"); }
fn ok(m: impl AsRef<str>)   { println!("  \x1b[32m✓\x1b[0m {}", m.as_ref()); }
fn deny(m: impl AsRef<str>) { println!("  \x1b[31m✗\x1b[0m {}", m.as_ref()); }
fn info(m: impl AsRef<str>) { println!("  \x1b[2m·\x1b[0m {}", m.as_ref()); }

fn fmt_duration(secs: u64) -> String {
    match secs {
        0..=59          => format!("{secs}s"),
        60..=3599       => format!("{}m", secs / 60),
        3600..=86_399   => format!("{}h", secs / 3600),
        _               => format!("{}d", secs / 86_400),
    }
}

fn hex_of(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b { s.push_str(&format!("{:02x}", byte)); }
    s
}

/// Set up a broker + 5 devices, mutually enrolled.
fn boot(tpm_dir: &Path) -> (Broker, HashMap<String, Device>) {
    let mut broker = Broker::new();
    let mut devices = HashMap::new();
    for (sub, role) in [
        ("admin1", "admin"), ("admin2", "admin"),
        ("user1", "user"),   ("user2", "user"), ("user3", "user"),
    ] {
        let device = Device::new(sub, broker.signing_pubkey().to_vec(), tpm_dir);
        broker.enroll(sub, role, device.pubkey());
        devices.insert(sub.to_string(), device);
    }
    (broker, devices)
}

fn try_decrypt(device: &Device, ticket: &OfflineTicket, nc: &[u8], expected_ok: bool, label: &str) {
    match device.decrypt(ticket, nc) {
        Ok(pt) => {
            if expected_ok {
                ok(format!("{label}: decrypted ok ({} bytes)", pt.len()));
            } else {
                deny(format!("{label}: decrypted but expected denial!"));
            }
        }
        Err(e) => {
            if expected_ok {
                deny(format!("{label}: should have decrypted but: {e}"));
            } else {
                ok(format!("{label}: correctly denied — {e}"));
            }
        }
    }
}

// ===========================================================================
// Entry point
// ===========================================================================

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 {
        run_file_demo(&args[1]);
    } else {
        run_short_demo();
    }
}

fn run_short_demo() {
    let ttl = configured_ticket_ttl();
    println!("nCryptor v2 — Auth Broker Demo (short)");
    println!("======================================");
    println!("Broker holds NO private keys. Each device owns its own keypair.");
    println!("Tickets are ECDSA-P256-signed by broker, verified locally on-device.");
    println!("Ticket TTL: {}s ({})\n", ttl, fmt_duration(ttl));

    let tpm_dir = std::env::temp_dir().join("ncryptor-demo-tpm");
    let _ = std::fs::create_dir_all(&tpm_dir);
    let (mut broker, devices) = boot(&tpm_dir);
    let plaintext = b"Confidential project Alpha briefing.\nDo not redistribute.";

    step(1, "PKCE login for everyone");
    let mut jwt = HashMap::new();
    for sub in ["admin1","admin2","user1","user2","user3"] {
        jwt.insert(sub, login(&mut broker, sub));
    }
    info(format!("user1 jti = {}", jti_of(&jwt["user1"])));
    ok("All five users obtained JWTs via PKCE (S256)");

    step(2, "admin1 shares with user1, user2 (NOT user3)");
    let nc = broker.share(&jwt["admin1"], plaintext, &["user1", "user2"]).unwrap();
    info(format!("Recipient blocks: {:?}", broker.list_recipients(&nc).unwrap()));

    step(3, "Each device fetches a long-lived ticket and decrypts locally");
    for sub in ["user1","user2","user3","admin1"] {
        let t = broker.issue_ticket(&jwt[sub], ttl).unwrap();
        let expect = sub == "user1" || sub == "user2";
        try_decrypt(&devices[sub], &t, &nc, expect, sub);
    }

    step(4, "admin1 revokes user1's session; user1 cannot get a fresh ticket");
    broker.revoke_session(&jwt["admin1"], &jti_of(&jwt["user1"])).unwrap();
    match broker.issue_ticket(&jwt["user1"], ttl) {
        Ok(_) => deny("got ticket but should have failed"),
        Err(e) => ok(format!("ticket request denied: {e}")),
    }
    info("user1 re-logs in for a fresh JWT");
    jwt.insert("user1", login(&mut broker, "user1"));
    let t = broker.issue_ticket(&jwt["user1"], ttl).unwrap();
    try_decrypt(&devices["user1"], &t, &nc, true, "user1 (re-logged in)");

    step(5, "Tampering: flip a byte in ciphertext");
    let mut tampered = nc.clone();
    let i = tampered.len() - 100;
    tampered[i] ^= 0x01;
    let t = broker.issue_ticket(&jwt["user2"], ttl).unwrap();
    try_decrypt(&devices["user2"], &t, &tampered, false, "user2 on tampered file");

    println!("\nDemo complete.");
}

// ===========================================================================
// Full file demo: encrypt a real file for all users, revoke user3, go offline
// ===========================================================================

fn run_file_demo(path: &str) {
    let ttl = configured_ticket_ttl();
    println!("nCryptor v2 — File Sharing Demo");
    println!("================================");
    println!("Broker holds NO private keys. Each device owns its own keypair.");
    println!("Ticket TTL: {}s ({})", ttl, fmt_duration(ttl));
    println!("Input file: {path}");

    let plaintext = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => { eprintln!("read {path}: {e}"); std::process::exit(1); }
    };
    let sha = digest::digest(&digest::SHA256, &plaintext);
    println!("  size: {} bytes  sha256: {}", plaintext.len(), hex_of(sha.as_ref()));

    let tpm_dir = PathBuf::from("/Users/keans/Desktop/tpm-tokens");
    let _ = std::fs::create_dir_all(&tpm_dir);
    let (mut broker, devices) = boot(&tpm_dir);
    let all = ["admin1", "admin2", "user1", "user2", "user3"];

    step(1, "PKCE login for everyone");
    let mut jwt: HashMap<&str, String> = HashMap::new();
    for u in &all { jwt.insert(*u, login(&mut broker, u)); }
    ok("All five users logged in");

    step(2, "admin1 shares the file with ALL users");
    let t0 = std::time::Instant::now();
    let nc = broker.share(&jwt["admin1"], &plaintext, &all).unwrap();
    let elapsed = t0.elapsed();
    info(format!("Encrypted {} → {} bytes ({:.2} ms)",
                 plaintext.len(), nc.len(), elapsed.as_secs_f64() * 1000.0));
    info(format!("Recipient blocks: {:?}", broker.list_recipients(&nc).unwrap()));
    let out_path = format!("{path}.nc");
    std::fs::write(&out_path, &nc).unwrap();
    ok(format!("Wrote {out_path}"));

    step(3, "Devices fetch tickets and decrypt locally (online happy path)");
    for u in &all {
        let t = broker.issue_ticket(&jwt[u], ttl).unwrap();
        match devices[*u].decrypt(&t, &nc) {
            Ok(pt) => {
                let s = digest::digest(&digest::SHA256, &pt);
                let ok_match = pt == plaintext;
                if ok_match {
                    ok(format!("{u} decrypted on-device ({} bytes, sha256={}…)",
                               pt.len(), &hex_of(s.as_ref())[..16]));
                } else {
                    deny(format!("{u} decrypted but content mismatched"));
                }
            }
            Err(e) => deny(format!("{u}: {e}")),
        }
    }

    step(4, "admin1 revokes user3");
    broker.revoke_user(&jwt["admin1"], "user3").unwrap();
    info("user3 deprovisioned in the directory");

    step(5, "user3 tries to get a new ticket → denied");
    match broker.issue_ticket(&jwt["user3"], ttl) {
        Ok(_) => deny("got ticket but should have failed"),
        Err(e) => ok(format!("ticket denied: {e}")),
    }
    info("Other users still get tickets and decrypt normally:");
    for u in &all {
        if *u == "user3" { continue; }
        let t = broker.issue_ticket(&jwt[u], ttl).unwrap();
        match devices[*u].decrypt(&t, &nc) {
            Ok(_) => ok(format!("{u} ok")),
            Err(e) => deny(format!("{u}: {e}")),
        }
    }

    step(6, "Re-share without user3 (proper rotation, new CEK)");
    let still_authorized = ["admin1", "admin2", "user1", "user2"];
    let nc2 = broker.share(&jwt["admin1"], &plaintext, &still_authorized).unwrap();
    let out_path2 = format!("{path}.rotated.nc");
    std::fs::write(&out_path2, &nc2).unwrap();
    ok(format!("Wrote {out_path2} ({} blocks)",
               broker.list_recipients(&nc2).unwrap().len()));

    // -----------------------------------------------------------------
    // Offline scenario
    // -----------------------------------------------------------------
    println!("\n══════ Offline scenario: TPM-sealed tickets, broker unreachable ══════");

    // Demo override: this scenario needs an observable expiry, so we use
    // a short literal regardless of the configured production TTL.
    let ticket_ttl = 3u64;
    info(format!("Demo TTL override: {ticket_ttl}s (production default: {}s = {})",
                 ttl, fmt_duration(ttl)));
    info(format!("Reset broker state (re-instate user3) for clean offline scenario"));
    let (mut broker, devices) = boot(&tpm_dir);
    let mut jwt: HashMap<&str, String> = HashMap::new();
    for u in &all { jwt.insert(*u, login(&mut broker, u)); }
    let nc = broker.share(&jwt["admin1"], &plaintext, &all).unwrap();

    step(7, "Each device requests an offline ticket and seals it to its TPM");
    info(format!("TTL = {ticket_ttl}s, written to {}/", tpm_dir.display()));
    for u in &all {
        let t = broker.issue_ticket(&jwt[u], ticket_ttl).unwrap();
        devices[*u].tpm_seal(&t);
        ok(format!("tpm-token-{u}.json sealed (exp={})", t.exp));
    }

    step(8, "Go offline. Each device unseals its TPM token and decrypts locally");
    info("Broker is unreachable. Devices verify ticket signatures with broker pubkey.");
    for u in &all {
        let t = devices[*u].tpm_unseal().unwrap();
        match devices[*u].decrypt(&t, &nc) {
            Ok(_) => ok(format!("{u}: TPM unseal + verify ECDSA P-256 sig + decrypt OK")),
            Err(e) => deny(format!("{u}: {e}")),
        }
    }

    step(9, "While offline, admin1 deprovisions user3 in the broker");
    broker.revoke_user(&jwt["admin1"], "user3").unwrap();
    info("user3's device doesn't know — TPM token is still cryptographically valid");
    let t = devices["user3"].tpm_unseal().unwrap();
    match devices["user3"].decrypt(&t, &nc) {
        Ok(_) => info("user3 still decrypts offline — bounded revocation lag"),
        Err(e) => ok(format!("user3 denied: {e}")),
    }

    step(10, "Wait for tickets to expire …");
    info(format!("sleeping {}s past TTL", ticket_ttl + 1));
    std::thread::sleep(std::time::Duration::from_secs(ticket_ttl + 1));
    for u in &all {
        let t = devices[*u].tpm_unseal().unwrap();
        match devices[*u].decrypt(&t, &nc) {
            Ok(_) => deny(format!("{u}: TTL didn't help")),
            Err(e) => ok(format!("{u}: {e}")),
        }
    }

    step(11, "Devices reconnect. Refresh tickets where allowed; wipe where not.");
    for u in &all {
        match broker.issue_ticket(&jwt[u], ticket_ttl) {
            Ok(t) => {
                devices[*u].tpm_seal(&t);
                ok(format!("{u}: tpm-token-{u}.json refreshed"));
            }
            Err(e) => {
                devices[*u].tpm_wipe();
                deny(format!("{u}: cannot refresh — {e} (TPM blob wiped)"));
            }
        }
    }

    step(12, "Final decrypt attempt for everyone");
    for u in &all {
        match devices[*u].tpm_unseal() {
            Some(t) => match devices[*u].decrypt(&t, &nc) {
                Ok(_) => ok(format!("{u}: decrypted")),
                Err(e) => ok(format!("{u}: {e}")),
            },
            None => ok(format!("{u}: no TPM token present — cannot decrypt")),
        }
    }

    println!("\nDemo complete.");
    println!("\nKey properties demonstrated:");
    println!("  • Broker holds zero user private keys — only public-key directory");
    println!("  • Devices own keypairs (TPM-sealed in production)");
    println!("  • Offline tickets are ECDSA-P256-signed by broker, verified on-device");
    println!("  • Revocation lag = ticket TTL (tunable per use case)");
    println!("\nArtifacts:");
    println!("  {out_path}            — original share (all 5 users)");
    println!("  {out_path2}    — rotated share (no user3)");
    println!("  {}/tpm-token-*.json   — simulated TPM-sealed tickets",
             tpm_dir.display());
}
