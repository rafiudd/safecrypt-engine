//! safecrypt-cli — command-line device simulator + share/read tool.
//!
//! Talks to the deployed broker at devices.mysafeconsole.com by default.
//! Per-identity state under ~/.safecrypt/{identity}/.
//!
//! Auth: the broker validates Cognito ID / access tokens directly. You
//! provide the token via the SAFECRYPT_JWT env var (per identity, easiest
//! to `--identity NAME login TOKEN` which just stashes it in the profile
//! directory), or via `--jwt TOKEN`. Obtain a token however your app
//! normally does — Cognito hosted UI, `aws cognito-idp initiate-auth`,
//! Amplify Auth on the frontend, etc.
//!
//! Common flow:
//!
//!   safecrypt-cli --identity alice login "$ALICE_COGNITO_ID_TOKEN"
//!   safecrypt-cli --identity alice enroll
//!   safecrypt-cli --identity alice ticket
//!
//!   safecrypt-cli --identity bob   login "$BOB_COGNITO_ID_TOKEN"
//!   safecrypt-cli --identity bob   enroll
//!   safecrypt-cli --identity bob   ticket
//!
//!   BOB_SUB=$(safecrypt-cli --identity bob whoami | awk '/sub:/ {print $2}')
//!   safecrypt-cli --identity alice share hello.txt hello.nc "$BOB_SUB"
//!   safecrypt-cli --identity bob   read  hello.nc  out.txt
//!   diff hello.txt out.txt        # should be empty

use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::agreement::{self, ECDH_P384};
use aws_lc_rs::kem::DecapsulationKey;
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

use serde::{Deserialize, Serialize};

use ncryptor_sample::stream;
use ncryptor_sample::v2::header::V2Header;
use ncryptor_sample::v2::keypair::{compute_key_id, RecipientPublicKey, UserKeyBundle, ML_KEM_ALG};
use ncryptor_sample::v2::recipient;

const DEFAULT_BROKER: &str = "https://devices.mysafeconsole.com/v1/safecrypt";
const DEFAULT_TICKET_TTL: u64 = 86_400; // 1 day

// ──────────────────────────────────────────────────────────────────────────
// Args
// ──────────────────────────────────────────────────────────────────────────

struct Global {
    identity: String,
    broker: String,
    jwt_override: Option<String>,
}

fn usage() -> ! {
    eprintln!(
        r#"safecrypt-cli — SafeCrypt device simulator + share/read tool

USAGE:
  safecrypt-cli [--identity NAME] [--broker URL] [--jwt TOKEN] COMMAND [ARGS]

FLAGS:
  --identity NAME    Profile directory under ~/.safecrypt/ (default: "default")
  --broker URL       Broker base URL (default: {})
  --jwt TOKEN        Cognito ID/access token (overrides stored + env)

COMMANDS:
  login TOKEN                   Stash a Cognito JWT for this identity + cache broker pubkey
  enroll                        Generate hybrid keypair, POST to /enroll
  ticket [--ttl SECS]           Fetch an offline ticket (default TTL: 1 day)
  share INFILE OUTFILE.nc SUB...  Encrypt INFILE for one or more recipient Cognito subs (NC02)
  read  INFILE.nc  OUTFILE      Decrypt using this identity's keys + ticket (NC02 or NC03)
  info  FILE.nc                 Show file metadata (NC02 recipient blocks or NC03 fileId)
  whoami                        Show current identity state (JWT/ticket freshness)
  vault SUBCMD [ARGS]           Vault operations (constant-header NC03 files) — see below

VAULT SUBCOMMANDS:
  vault create NAME                     Create a vault; owner + all owner's devices become members
  vault info VAULTID                    Show vault metadata + members
  vault grant VAULTID SUB               Add another user (all their devices) to a vault
  vault revoke VAULTID KEYID            Remove a specific device (owner only)
  vault share VAULTID IN OUT.nc         Encrypt IN into vault as an NC03 file
  vault read IN.nc OUT                  Decrypt an NC03 file (looks up vault via broker)

ENV:
  SAFECRYPT_BROKER               Overrides --broker
  SAFECRYPT_IDENTITY             Overrides --identity
  SAFECRYPT_JWT                  Overrides stored token (still cached to disk on login)
"#,
        DEFAULT_BROKER
    );
    exit(2);
}

fn parse_globals(argv: &mut Vec<String>) -> Global {
    let identity = std::env::var("SAFECRYPT_IDENTITY").unwrap_or_else(|_| "default".into());
    let broker = std::env::var("SAFECRYPT_BROKER").unwrap_or_else(|_| DEFAULT_BROKER.into());
    let jwt_override = std::env::var("SAFECRYPT_JWT").ok();
    let mut g = Global { identity, broker, jwt_override };

    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--identity" if i + 1 < argv.len() => {
                g.identity = argv.remove(i + 1);
                argv.remove(i);
            }
            "--broker" if i + 1 < argv.len() => {
                g.broker = argv.remove(i + 1);
                argv.remove(i);
            }
            "--jwt" if i + 1 < argv.len() => {
                g.jwt_override = Some(argv.remove(i + 1));
                argv.remove(i);
            }
            "-h" | "--help" => usage(),
            _ => i += 1,
        }
    }
    g
}

/// Get the effective JWT: --jwt / env override wins, then the stored one.
fn effective_jwt(g: &Global) -> Result<String, String> {
    if let Some(j) = &g.jwt_override { return Ok(j.clone()); }
    let sd = state_dir(&g.identity);
    read_str(&sd.join("jwt.txt")).ok_or_else(||
        "no JWT — run `login TOKEN` or set SAFECRYPT_JWT or pass --jwt".into())
}

// ──────────────────────────────────────────────────────────────────────────
// State (per-identity, on disk)
// ──────────────────────────────────────────────────────────────────────────

fn state_dir(identity: &str) -> PathBuf {
    let home = std::env::var("HOME").expect("HOME");
    let p = PathBuf::from(home).join(".safecrypt").join(identity);
    fs::create_dir_all(&p).expect("mkdir state");
    p
}

fn write_bytes(p: &Path, data: &[u8]) { fs::write(p, data).expect("write"); }
fn read_bytes(p: &Path) -> Option<Vec<u8>> { fs::read(p).ok() }
fn read_str(p: &Path)   -> Option<String>  { fs::read_to_string(p).ok().map(|s| s.trim().into()) }

#[derive(Serialize, Deserialize, Debug)]
struct OfflineTicket {
    sub: String,
    exp: u64,
    nonce: String,
    sig: String,   // hex DER
}

// ──────────────────────────────────────────────────────────────────────────
// HTTP
// ──────────────────────────────────────────────────────────────────────────

fn json_post(url: &str, jwt: Option<&str>, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut req = ureq::post(url).set("Content-Type", "application/json");
    if let Some(j) = jwt { req = req.set("Authorization", &format!("Bearer {j}")); }
    let resp = req.send_string(&body.to_string())
        .map_err(|e| format!("http {url}: {e}"))?;
    resp.into_json().map_err(|e| format!("decode json: {e}"))
}

fn json_get(url: &str, jwt: Option<&str>) -> Result<serde_json::Value, String> {
    let mut req = ureq::get(url);
    if let Some(j) = jwt { req = req.set("Authorization", &format!("Bearer {j}")); }
    let resp = req.call().map_err(|e| format!("http {url}: {e}"))?;
    resp.into_json().map_err(|e| format!("decode json: {e}"))
}

fn bytes_get(url: &str) -> Result<Vec<u8>, String> {
    let resp = ureq::get(url).call().map_err(|e| format!("http {url}: {e}"))?;
    let mut buf = Vec::new();
    resp.into_reader().read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

// ──────────────────────────────────────────────────────────────────────────
// Keypair persistence (mirrors safecrypt-ffi::persist)
// ──────────────────────────────────────────────────────────────────────────

const P384_PRIV_LEN: usize = 48;
const FORMAT_VERSION: u8 = 1;

struct StoredBundle {
    p384_priv: [u8; P384_PRIV_LEN],
    pqc_priv:  Vec<u8>,
    bundle:    UserKeyBundle,
}

fn generate_bundle() -> StoredBundle {
    let mut p384_priv = [0u8; P384_PRIV_LEN];
    aws_lc_rs::rand::fill(&mut p384_priv).unwrap();
    let classical_private = agreement::PrivateKey::from_private_key(&ECDH_P384, &p384_priv)
        .expect("p384");
    let classical_public = classical_private.compute_public_key().unwrap().as_ref().to_vec();

    let pqc_private = DecapsulationKey::generate(ML_KEM_ALG).unwrap();
    let pqc_priv    = pqc_private.key_bytes().unwrap().as_ref().to_vec();
    let pqc_public_bytes = pqc_private.encapsulation_key().unwrap().key_bytes().unwrap().as_ref().to_vec();

    StoredBundle {
        p384_priv,
        pqc_priv,
        bundle: UserKeyBundle { classical_private, classical_public, pqc_private, pqc_public_bytes },
    }
}

fn serialize_bundle(sb: &StoredBundle) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(FORMAT_VERSION);
    buf.push(0);
    push_lp(&mut buf, &sb.p384_priv);
    push_lp(&mut buf, &sb.pqc_priv);
    push_lp(&mut buf, &sb.bundle.classical_public);
    push_lp(&mut buf, &sb.bundle.pqc_public_bytes);
    buf
}

fn deserialize_bundle(blob: &[u8]) -> Result<StoredBundle, String> {
    if blob.len() < 2 || blob[0] != FORMAT_VERSION {
        return Err("bad bundle format".into());
    }
    let mut p = 2;
    let p384_priv = read_lp(blob, &mut p)?;
    let pqc_priv  = read_lp(blob, &mut p)?;
    let classical_public = read_lp(blob, &mut p)?;
    let pqc_public_bytes = read_lp(blob, &mut p)?;

    if p384_priv.len() != P384_PRIV_LEN { return Err("bad p384 len".into()); }

    let classical_private = agreement::PrivateKey::from_private_key(&ECDH_P384, &p384_priv)
        .map_err(|_| "p384 reconstruct")?;
    let pqc_private = DecapsulationKey::new(ML_KEM_ALG, &pqc_priv)
        .map_err(|_| "ml-kem reconstruct")?;

    let mut arr = [0u8; P384_PRIV_LEN];
    arr.copy_from_slice(&p384_priv);
    Ok(StoredBundle {
        p384_priv: arr,
        pqc_priv,
        bundle: UserKeyBundle {
            classical_private,
            classical_public,
            pqc_private,
            pqc_public_bytes,
        },
    })
}

fn push_lp(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s);
}

fn read_lp(blob: &[u8], p: &mut usize) -> Result<Vec<u8>, String> {
    if *p + 4 > blob.len() { return Err("truncated".into()); }
    let n = u32::from_le_bytes(blob[*p..*p+4].try_into().unwrap()) as usize;
    *p += 4;
    if *p + n > blob.len() { return Err("truncated body".into()); }
    let out = blob[*p..*p+n].to_vec();
    *p += n;
    Ok(out)
}

// ──────────────────────────────────────────────────────────────────────────
// crypto helpers
// ──────────────────────────────────────────────────────────────────────────

fn derive_mac_key(cek: &[u8; 32]) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, cek);
    let tag = hmac::sign(&key, b"SafeSync-v2-MAC-Key");
    let mut mk = [0u8; 32];
    mk.copy_from_slice(&tag.as_ref()[..32]);
    mk
}

fn verify_ticket(ticket: &OfflineTicket, broker_pub: &[u8]) -> Result<(), String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    if now > ticket.exp { return Err(format!("ticket expired at {} (now {})", ticket.exp, now)); }
    let msg = format!("{}:{}:{}", ticket.sub, ticket.exp, ticket.nonce);
    let sig = hex::decode(&ticket.sig).map_err(|e| format!("hex sig: {e}"))?;
    // sc_verify_ticket in the FFI accepts either raw 65-byte X9.62 or 91-byte DER SPKI;
    // do the same trim here.
    let raw = extract_p256_point(broker_pub)?;
    let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw);
    pk.verify(&msg.as_bytes(), &sig).map_err(|_| "ticket sig invalid".into())
}

fn extract_p256_point(input: &[u8]) -> Result<&[u8], String> {
    if input.len() == 65 && input[0] == 0x04 { return Ok(input); }
    const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
    ];
    if input.len() == 91 && input.starts_with(P256_SPKI_PREFIX) && input[26] == 0x04 {
        return Ok(&input[26..]);
    }
    Err("broker-pub not a P-256 X9.62 point or SPKI".into())
}

// ──────────────────────────────────────────────────────────────────────────
// Commands
// ──────────────────────────────────────────────────────────────────────────

fn cmd_login(g: &Global, argv: &[String]) -> Result<(), String> {
    let jwt = argv.first().ok_or("usage: login COGNITO_JWT")?.trim();
    let sd  = state_dir(&g.identity);

    // Peek at the JWT payload (no signature check — that happens broker-side)
    // to display the Cognito sub back to the operator.
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 { return Err("does not look like a JWT (expected header.payload.sig)".into()); }
    use base64::Engine;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1]).map_err(|e| format!("bad base64 payload: {e}"))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|e| format!("bad JSON payload: {e}"))?;
    let sub = claims["sub"].as_str().unwrap_or("<missing sub>");
    let iss = claims["iss"].as_str().unwrap_or("<no iss>");
    let email = claims["email"].as_str();
    let username = claims["cognito:username"].as_str();
    let token_use = claims["token_use"].as_str().unwrap_or("<no token_use>");

    // Cache broker pubkey opportunistically (needed for offline verify at read time).
    let broker_pub = bytes_get(&format!("{}/broker-pub", g.broker))?;
    write_bytes(&sd.join("broker-pub.der"), &broker_pub);

    write_bytes(&sd.join("jwt.txt"), jwt.as_bytes());
    write_bytes(&sd.join("sub.txt"), sub.as_bytes());
    println!("✓ token stashed for identity '{}'", g.identity);
    println!("  sub:       {sub}");
    if let Some(u) = username { println!("  username:  {u}"); }
    if let Some(e) = email    { println!("  email:     {e}"); }
    println!("  iss:       {iss}");
    println!("  token_use: {token_use}");
    println!("  state:     {}", sd.display());
    Ok(())
}

fn cmd_enroll(g: &Global, _argv: &[String]) -> Result<(), String> {
    let jwt = effective_jwt(g)?;
    let sd = state_dir(&g.identity);

    let bundle = generate_bundle();
    let bytes  = serialize_bundle(&bundle);
    write_bytes(&sd.join("keys.bin"), &bytes);

    // Go marshals []byte as base64 std-encoded strings; match that on the
    // send + receive sides.
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&bundle.bundle.classical_public);
    let b64_pqc = base64::engine::general_purpose::STANDARD.encode(&bundle.bundle.pqc_public_bytes);
    let r = json_post(&format!("{}/enroll", g.broker), Some(&jwt), &serde_json::json!({
        "classicalPub": b64,
        "pqcPub":       b64_pqc,
        "deviceLabel":  format!("safecrypt-cli ({})", g.identity),
    }))?;
    let key_id = r["keyId"].as_str().unwrap_or("?");
    println!("✓ enrolled — key_id prefix {}…", &key_id[..std::cmp::min(24, key_id.len())]);
    Ok(())
}

fn cmd_ticket(g: &Global, argv: &[String]) -> Result<(), String> {
    let jwt = effective_jwt(g)?;
    let sd = state_dir(&g.identity);
    let mut ttl = DEFAULT_TICKET_TTL;
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "--ttl" && i + 1 < argv.len() {
            ttl = argv[i+1].parse().map_err(|e| format!("bad --ttl: {e}"))?;
            i += 2;
        } else { i += 1; }
    }

    let r = json_post(&format!("{}/ticket", g.broker), Some(&jwt), &serde_json::json!({
        "ttlSeconds": ttl,
    }))?;
    // Refresh broker-pub too — makes sure it's stored.
    if read_bytes(&sd.join("broker-pub.der")).is_none() {
        let bp = bytes_get(&format!("{}/broker-pub", g.broker))?;
        write_bytes(&sd.join("broker-pub.der"), &bp);
    }
    fs::write(sd.join("ticket.json"), serde_json::to_vec_pretty(&r).unwrap()).unwrap();
    let exp = r["exp"].as_u64().unwrap_or(0);
    println!("✓ ticket sealed (exp={exp}, ttl={ttl}s)");
    Ok(())
}

fn cmd_share(g: &Global, argv: &[String]) -> Result<(), String> {
    if argv.len() < 3 { return Err("usage: share INFILE OUTFILE.nc SUB [SUB…]".into()); }
    let jwt = effective_jwt(g)?;
    let _sd = state_dir(&g.identity);
    let (in_path, out_path, subs) = (&argv[0], &argv[1], &argv[2..]);

    let plaintext = fs::read(in_path).map_err(|e| format!("read {in_path}: {e}"))?;

    // Look up each recipient's device list. Broker returns:
    //   { "sub": "...", "devices": [{keyId, classicalPub, pqcPub, ...}, ...] }
    // Go marshals []byte as base64 std-encoded strings.
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut recipients: Vec<RecipientPublicKey> = Vec::new();
    let mut per_sub_counts: Vec<(String, usize)> = Vec::new();
    for sub in subs {
        let r = json_get(&format!("{}/pubkey/{}", g.broker, sub), Some(&jwt))
            .map_err(|e| format!("lookup {sub}: {e}"))?;
        let devices = r["devices"].as_array()
            .ok_or_else(|| format!("{sub}: response has no devices[]"))?;
        if devices.is_empty() {
            return Err(format!("{sub}: no devices enrolled"));
        }
        for d in devices {
            let classical = b64.decode(d["classicalPub"].as_str().unwrap_or(""))
                .map_err(|_| format!("{sub}: bad classicalPub"))?;
            let pqc       = b64.decode(d["pqcPub"].as_str().unwrap_or(""))
                .map_err(|_| format!("{sub}: bad pqcPub"))?;
            let key_id = compute_key_id(&classical, &pqc);
            recipients.push(RecipientPublicKey {
                classical_public: classical,
                pqc_public_bytes: pqc,
                key_id,
            });
        }
        per_sub_counts.push((sub.clone(), devices.len()));
        let label = per_sub_counts.last().unwrap();
        println!("  · {} ({} device{})", label.0, label.1, if label.1 == 1 {""} else {"s"});
    }

    let (header, cek) = V2Header::create(&recipients, 0x02)?;
    let mut out = header.to_bytes()?;
    let mac_key = derive_mac_key(&cek);
    stream::encrypt_file_simple(&plaintext, &mut out, &cek, &mac_key)?;
    fs::write(out_path, &out).map_err(|e| format!("write {out_path}: {e}"))?;
    println!("✓ encrypted {} bytes → {} ({} bytes, {} recipient blocks across {} sub{})",
             plaintext.len(), out_path, out.len(), recipients.len(),
             per_sub_counts.len(), if per_sub_counts.len() == 1 {""} else {"s"});
    Ok(())
}

fn cmd_read(g: &Global, argv: &[String]) -> Result<(), String> {
    if argv.len() < 2 { return Err("usage: read INFILE.nc OUTFILE".into()); }
    let sd = state_dir(&g.identity);
    let (in_path, out_path) = (&argv[0], &argv[1]);

    let ticket_json = read_bytes(&sd.join("ticket.json"))
        .ok_or("no ticket — run `ticket` first")?;
    let ticket: OfflineTicket = serde_json::from_slice(&ticket_json)
        .map_err(|e| format!("bad ticket: {e}"))?;
    let broker_pub = read_bytes(&sd.join("broker-pub.der"))
        .ok_or("no broker-pub.der — run `login` first")?;
    verify_ticket(&ticket, &broker_pub)?;

    let keys_bytes = read_bytes(&sd.join("keys.bin"))
        .ok_or("no keys.bin — run `enroll` first")?;
    let sb = deserialize_bundle(&keys_bytes)?;

    let nc = fs::read(in_path).map_err(|e| format!("read {in_path}: {e}"))?;
    let (header, header_size) = V2Header::from_bytes(&nc, &sb.bundle)
        .map_err(|e| format!("unwrap: {e}"))?;
    let cek = header.cek.ok_or("no CEK after unwrap")?;
    let mac_key = derive_mac_key(&cek);
    let plaintext = stream::decrypt_file(&nc[header_size..], &cek, &mac_key)?;
    fs::write(out_path, &plaintext).map_err(|e| format!("write: {e}"))?;
    println!("✓ decrypted {} → {} ({} bytes)", in_path, out_path, plaintext.len());
    Ok(())
}

fn cmd_info(_g: &Global, argv: &[String]) -> Result<(), String> {
    let path = argv.first().ok_or("usage: info FILE.nc")?;
    let nc = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    if nc.len() < 22 || &nc[..4] != b"NC02" { return Err("not an NC02 file".into()); }
    let count = u16::from_be_bytes([nc[6], nc[7]]) as usize;
    let mut pos = 22;
    println!("{path}: NC02 v{}, {} recipient blocks",
             u16::from_be_bytes([nc[4], nc[5]]), count);
    for i in 0..count {
        let (block, consumed) = recipient::RecipientBlock::from_bytes(&nc[pos..])?;
        let kid = &block.key_id;
        let ktype = match block.block_type {
            0x01 => "HYBRID",
            0x02 => "CLASSICAL",
            0x03 => "PASSWORD",
            _    => "UNKNOWN",
        };
        println!("  [{}] type={} key_id={}…", i, ktype, hex_short(kid, 12));
        pos += consumed;
    }
    Ok(())
}

fn cmd_whoami(g: &Global, _argv: &[String]) -> Result<(), String> {
    let sd = state_dir(&g.identity);
    let sub = read_str(&sd.join("sub.txt")).unwrap_or("<not logged in>".into());
    let jwt_ok = sd.join("jwt.txt").exists();
    let keys_ok = sd.join("keys.bin").exists();
    let ticket_ok = sd.join("ticket.json").exists();
    let ticket_exp = read_bytes(&sd.join("ticket.json")).and_then(|b|
        serde_json::from_slice::<OfflineTicket>(&b).ok()).map(|t| t.exp);

    println!("identity: {}", g.identity);
    println!("  sub:    {}", sub);
    println!("  broker: {}", g.broker);
    println!("  state:  {}", sd.display());
    println!("  jwt:    {}",    if jwt_ok    { "present" } else { "missing" });
    println!("  keys:   {}",    if keys_ok   { "present" } else { "missing" });
    println!("  ticket: {}",    if ticket_ok { "present" } else { "missing" });
    if let Some(exp) = ticket_exp {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let remain = exp as i64 - now as i64;
        println!("  ticket exp={} ({} sec {})", exp, remain.abs(),
                 if remain > 0 {"remaining"} else {"AGO — expired"});
    }
    Ok(())
}

fn hex_short(b: &[u8], n: usize) -> String {
    let mut s = String::with_capacity(n * 2);
    for byte in b.iter().take(n) { s.push_str(&format!("{:02x}", byte)); }
    s
}

// ──────────────────────────────────────────────────────────────────────────
// Vault (NC03) subcommands
// ──────────────────────────────────────────────────────────────────────────

use ncryptor_sample::v3;
use ncryptor_sample::v3::sharing as v3_sharing;
use v3_sharing::WrappedBundle;

fn cmd_vault(g: &Global, argv: &[String]) -> Result<(), String> {
    let sub = argv.first().ok_or(
        "usage: vault {create|info|grant|revoke|share|read} ...")?;
    let rest = &argv[1..];
    match sub.as_str() {
        "create" => cmd_vault_create(g, rest),
        "info"   => cmd_vault_info(g, rest),
        "grant"  => cmd_vault_grant(g, rest),
        "revoke" => cmd_vault_revoke(g, rest),
        "share"  => cmd_vault_share(g, rest),
        "read"   => cmd_vault_read(g, rest),
        _        => Err(format!("unknown vault subcommand: {sub}")),
    }
}

// -- helpers used by multiple subcommands -------------------------------

/// Fetch the caller's own device wraps for a vault from the broker,
/// unwrap the CEK with the local private key, return it.
fn fetch_and_unwrap_cek(
    g: &Global,
    jwt: &str,
    vault_id: &str,
    keys: &UserKeyBundle,
) -> Result<[u8; 32], String> {
    let resp = json_get(&format!("{}/vaults/{}/wrap", g.broker, vault_id), Some(jwt))
        .map_err(|e| format!("fetch wraps: {e}"))?;
    let wraps: Vec<WrappedBundle> = serde_json::from_value(resp["wraps"].clone())
        .map_err(|e| format!("bad wraps json: {e}"))?;
    if wraps.is_empty() { return Err("no wraps for your devices".into()); }
    v3_sharing::unwrap_cek_from_wraps(&wraps, keys)
}

/// Look up another user's enrolled devices via /pubkey/{sub} and return
/// their public bundles for wrap building.
fn fetch_user_pubkeys(g: &Global, jwt: &str, sub: &str)
    -> Result<Vec<(RecipientPublicKey, String)>, String>
{
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let r = json_get(&format!("{}/pubkey/{}", g.broker, sub), Some(jwt))
        .map_err(|e| format!("lookup {sub}: {e}"))?;
    let devices = r["devices"].as_array()
        .ok_or_else(|| format!("{sub}: response has no devices[]"))?;
    if devices.is_empty() { return Err(format!("{sub}: no devices enrolled")); }
    let mut out = Vec::new();
    for d in devices {
        let classical = b64.decode(d["classicalPub"].as_str().unwrap_or(""))
            .map_err(|_| format!("{sub}: bad classicalPub"))?;
        let pqc = b64.decode(d["pqcPub"].as_str().unwrap_or(""))
            .map_err(|_| format!("{sub}: bad pqcPub"))?;
        let key_id = compute_key_id(&classical, &pqc);
        out.push((RecipientPublicKey {
            classical_public: classical,
            pqc_public_bytes: pqc,
            key_id,
        }, sub.to_string()));
    }
    Ok(out)
}

fn load_my_keys(identity: &str) -> Result<StoredBundle, String> {
    let sd = state_dir(identity);
    let bytes = read_bytes(&sd.join("keys.bin"))
        .ok_or("no keys.bin — run `enroll` first")?;
    deserialize_bundle(&bytes)
}

// -- vault create --------------------------------------------------------

fn cmd_vault_create(g: &Global, argv: &[String]) -> Result<(), String> {
    let name = argv.first().ok_or("usage: vault create NAME")?;
    let jwt  = effective_jwt(g)?;
    let _keys = load_my_keys(&g.identity)?;

    // Generate CEK on-device, wrap for each of my own devices.
    // "My own devices" per broker directory (I may have enrolled from
    // more than one machine).
    let cek = v3_sharing::generate_cek()?;

    let my_sub = read_str(&state_dir(&g.identity).join("sub.txt"))
        .ok_or("no sub.txt — run `login` first")?;
    let my_devices = fetch_user_pubkeys(g, &jwt, &my_sub)?;
    let wraps = v3_sharing::wrap_for_devices(&cek, &my_devices)?;

    let resp = json_post(&format!("{}/vaults", g.broker), Some(&jwt),
        &serde_json::json!({ "name": name, "wraps": wraps }))?;
    let vid = resp["vaultId"].as_str().ok_or("no vaultId in response")?;
    println!("✓ vault created: {vid}");
    println!("  name:    {name}");
    println!("  owner:   {my_sub}");
    println!("  devices: {}", my_devices.len());
    // Zeroize is nice-to-have but CEK falls out of scope here; ok for demo
    Ok(())
}

// -- vault info ----------------------------------------------------------

fn cmd_vault_info(g: &Global, argv: &[String]) -> Result<(), String> {
    let vid = argv.first().ok_or("usage: vault info VAULTID")?;
    let jwt = effective_jwt(g)?;
    let r = json_get(&format!("{}/vaults/{}", g.broker, vid), Some(&jwt))?;
    println!("vault {}:", r["vaultId"].as_str().unwrap_or("?"));
    println!("  name:    {}", r["name"].as_str().unwrap_or(""));
    println!("  owner:   {}", r["ownerSub"].as_str().unwrap_or(""));
    println!("  created: {}", r["createdAt"].as_str().unwrap_or(""));
    println!("  members: {}", r["members"].as_array().map(|a| a.len()).unwrap_or(0));
    if let Some(m) = r["members"].as_array() {
        for x in m {
            if let Some(s) = x.as_str() { println!("    · {}", s); }
        }
    }
    Ok(())
}

// -- vault grant ---------------------------------------------------------

fn cmd_vault_grant(g: &Global, argv: &[String]) -> Result<(), String> {
    if argv.len() < 2 { return Err("usage: vault grant VAULTID SUB".into()); }
    let vid = &argv[0];
    let target_sub = &argv[1];
    let jwt = effective_jwt(g)?;
    let keys = load_my_keys(&g.identity)?;

    // Unwrap the vault CEK using our own device.
    let cek = fetch_and_unwrap_cek(g, &jwt, vid, &keys.bundle)?;

    // Look up target's devices, wrap CEK for each.
    let devices = fetch_user_pubkeys(g, &jwt, target_sub)?;
    let wraps = v3_sharing::wrap_for_devices(&cek, &devices)?;

    // Broker returns 204 No Content — don't parse JSON from an empty body.
    let url = format!("{}/vaults/{}/wrap", g.broker, vid);
    let resp = ureq::post(&url)
        .set("Authorization", &format!("Bearer {jwt}"))
        .set("Content-Type", "application/json")
        .send_string(&serde_json::json!({ "wraps": wraps }).to_string())
        .map_err(|e| format!("grant: {e}"))?;
    if resp.status() < 200 || resp.status() >= 300 {
        return Err(format!("grant returned HTTP {}", resp.status()));
    }
    println!("✓ granted {target_sub} ({} device{})", devices.len(),
        if devices.len() == 1 {""} else {"s"});
    Ok(())
}

// -- vault revoke --------------------------------------------------------

fn cmd_vault_revoke(g: &Global, argv: &[String]) -> Result<(), String> {
    if argv.len() < 2 { return Err("usage: vault revoke VAULTID KEYID".into()); }
    let vid = &argv[0];
    let kid = &argv[1];
    let jwt = effective_jwt(g)?;
    let url = format!("{}/vaults/{}/wrap/{}", g.broker, vid, kid);
    let resp = ureq::delete(&url).set("Authorization", &format!("Bearer {jwt}"))
        .call().map_err(|e| format!("delete: {e}"))?;
    println!("✓ revoked device {} (HTTP {})", kid, resp.status());
    Ok(())
}

// -- vault share ---------------------------------------------------------

fn cmd_vault_share(g: &Global, argv: &[String]) -> Result<(), String> {
    if argv.len() < 3 { return Err("usage: vault share VAULTID INFILE OUTFILE.nc".into()); }
    let vid = &argv[0];
    let in_path = &argv[1];
    let out_path = &argv[2];
    let jwt = effective_jwt(g)?;
    let keys = load_my_keys(&g.identity)?;

    // Get vault CEK.
    let cek = fetch_and_unwrap_cek(g, &jwt, vid, &keys.bundle)?;

    // Fresh fileId for this file.
    let file_id = v3_sharing::generate_file_id()?;

    // Encrypt.
    let plaintext = fs::read(in_path).map_err(|e| format!("read {in_path}: {e}"))?;
    let nc = v3::encrypt(&plaintext, &cek, &file_id)?;
    fs::write(out_path, &nc).map_err(|e| format!("write {out_path}: {e}"))?;

    // Register with broker so recipients can resolve.
    let file_id_hex = hex::encode(file_id);
    let url = format!("{}/vaults/{}/files/{}", g.broker, vid, file_id_hex);
    let resp = ureq::post(&url)
        .set("Authorization", &format!("Bearer {jwt}"))
        .call()
        .map_err(|e| format!("register file: {e}"))?;
    if resp.status() != 201 && resp.status() != 204 {
        return Err(format!("register file returned {}", resp.status()));
    }

    println!("✓ shared {} → {} ({} bytes, header=70 B constant)",
             in_path, out_path, nc.len());
    println!("  fileId: {file_id_hex}");
    println!("  vault:  {vid}");
    Ok(())
}

// -- vault read ----------------------------------------------------------

fn cmd_vault_read(g: &Global, argv: &[String]) -> Result<(), String> {
    if argv.len() < 2 { return Err("usage: vault read INFILE.nc OUTFILE".into()); }
    let in_path = &argv[0];
    let out_path = &argv[1];
    let jwt = effective_jwt(g)?;
    let keys = load_my_keys(&g.identity)?;

    let nc = fs::read(in_path).map_err(|e| format!("read {in_path}: {e}"))?;
    let header = v3::parse_header(&nc)?;
    let file_id_hex = hex::encode(header.file_id);

    // Ask broker for our wraps for this file.
    let resp = json_get(
        &format!("{}/files/{}/wrap", g.broker, file_id_hex),
        Some(&jwt))?;
    let wraps: Vec<WrappedBundle> = serde_json::from_value(resp["wraps"].clone())
        .map_err(|e| format!("bad wraps json: {e}"))?;
    let vault_id = resp["vaultId"].as_str().unwrap_or("?");
    let cek = v3_sharing::unwrap_cek_from_wraps(&wraps, &keys.bundle)?;

    let plaintext = v3::decrypt(&nc, &cek)?;
    fs::write(out_path, &plaintext).map_err(|e| format!("write {out_path}: {e}"))?;
    println!("✓ decrypted {} → {} ({} bytes)", in_path, out_path, plaintext.len());
    println!("  vault:  {vault_id}");
    println!("  fileId: {file_id_hex}");
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────────
// main
// ──────────────────────────────────────────────────────────────────────────

fn main() {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    let g = parse_globals(&mut argv);

    if argv.is_empty() { usage(); }
    let cmd = argv.remove(0);
    let result = match cmd.as_str() {
        "login"   => cmd_login(&g, &argv),
        "enroll"  => cmd_enroll(&g, &argv),
        "ticket"  => cmd_ticket(&g, &argv),
        "share"   => cmd_share(&g, &argv),
        "read"    => cmd_read(&g, &argv),
        "info"    => cmd_info(&g, &argv),
        "whoami"  => cmd_whoami(&g, &argv),
        "vault"   => cmd_vault(&g, &argv),
        _         => usage(),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        exit(1);
    }
}

// Needed for ureq's into_reader ↦ Read::read_to_end
use std::io::Read;