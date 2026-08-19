//! Tests for nCryptor v2 hybrid PQC encryption.

use crate::v2::keypair::UserKeyBundle;
use crate::v2::recipient::{self, RecipientBlock};
use crate::v2::header::V2Header;

#[test]
fn test_keygen() {
    let user = UserKeyBundle::generate().unwrap();
    let pub_bundle = user.public_bundle();

    // P-384 uncompressed public key = 97 bytes (0x04 + 48 + 48)
    assert_eq!(pub_bundle.classical_public.len(), 97);
    // ML-KEM-1024 encapsulation key = 1568 bytes
    assert_eq!(pub_bundle.pqc_public_bytes.len(), 1568);
    // Key ID is 32 bytes (SHA-256)
    assert_eq!(pub_bundle.key_id.len(), 32);
}

#[test]
fn test_wrap_unwrap_single_recipient() {
    let user = UserKeyBundle::generate().unwrap();
    let pub_bundle = user.public_bundle();

    let cek: [u8; 32] = [0x42; 32];

    // Wrap
    let block = recipient::wrap_cek_hybrid(&cek, &pub_bundle).unwrap();
    assert_eq!(block.block_type, recipient::BLOCK_TYPE_HYBRID);
    assert_eq!(block.key_id, pub_bundle.key_id);
    assert_eq!(block.ephemeral_classical_pub.len(), 97);
    assert_eq!(block.pqc_ciphertext.len(), 1568);
    assert_eq!(block.wrapped_cek.len(), 40);

    // Unwrap
    let recovered = recipient::unwrap_cek_hybrid(&block, &user).unwrap();
    assert_eq!(recovered, cek);
}

#[test]
fn test_wrong_user_cannot_unwrap() {
    let alice = UserKeyBundle::generate().unwrap();
    let bob = UserKeyBundle::generate().unwrap();

    let cek: [u8; 32] = [0xAA; 32];

    // Wrap for Alice
    let block = recipient::wrap_cek_hybrid(&cek, &alice.public_bundle()).unwrap();

    // Bob tries to unwrap — should fail
    let result = recipient::unwrap_cek_hybrid(&block, &bob);
    assert!(result.is_err(), "Bob should not be able to unwrap Alice's CEK");
}

#[test]
fn test_multi_recipient_wrap() {
    let alice = UserKeyBundle::generate().unwrap();
    let bob = UserKeyBundle::generate().unwrap();
    let charlie = UserKeyBundle::generate().unwrap();

    let cek: [u8; 32] = [0x55; 32];

    // Wrap for all three
    let block_alice = recipient::wrap_cek_hybrid(&cek, &alice.public_bundle()).unwrap();
    let block_bob = recipient::wrap_cek_hybrid(&cek, &bob.public_bundle()).unwrap();
    let block_charlie = recipient::wrap_cek_hybrid(&cek, &charlie.public_bundle()).unwrap();

    // Each can unwrap the same CEK
    assert_eq!(recipient::unwrap_cek_hybrid(&block_alice, &alice).unwrap(), cek);
    assert_eq!(recipient::unwrap_cek_hybrid(&block_bob, &bob).unwrap(), cek);
    assert_eq!(recipient::unwrap_cek_hybrid(&block_charlie, &charlie).unwrap(), cek);

    // Cross-unwrap fails
    assert!(recipient::unwrap_cek_hybrid(&block_alice, &bob).is_err());
    assert!(recipient::unwrap_cek_hybrid(&block_bob, &charlie).is_err());
}

#[test]
fn test_recipient_block_serialization() {
    let user = UserKeyBundle::generate().unwrap();
    let cek: [u8; 32] = [0x77; 32];

    let block = recipient::wrap_cek_hybrid(&cek, &user.public_bundle()).unwrap();

    // Serialize
    let bytes = block.to_bytes();
    assert!(bytes.len() > 1600); // At least 1568 (ML-KEM) + 97 (P-384) + 40 (wrapped) + overhead

    // Deserialize
    let (recovered_block, consumed) = recipient::RecipientBlock::from_bytes(&bytes).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(recovered_block.block_type, block.block_type);
    assert_eq!(recovered_block.key_id, block.key_id);
    assert_eq!(recovered_block.ephemeral_classical_pub, block.ephemeral_classical_pub);
    assert_eq!(recovered_block.pqc_ciphertext, block.pqc_ciphertext);
    assert_eq!(recovered_block.wrapped_cek, block.wrapped_cek);

    // Unwrap from deserialized block
    let recovered_cek = recipient::unwrap_cek_hybrid(&recovered_block, &user).unwrap();
    assert_eq!(recovered_cek, cek);
}

#[test]
fn test_v2_header_single_recipient() {
    let alice = UserKeyBundle::generate().unwrap();

    let recipients = vec![alice.public_bundle()];
    let (header, cek) = V2Header::create(&recipients, 0x02).unwrap();

    assert_eq!(header.version, 0x0002);
    assert_eq!(header.flags, 0x02);
    assert_eq!(header.recipients.len(), 1);
    assert_eq!(header.cek, Some(cek));

    // Serialize
    let bytes = header.to_bytes().unwrap();

    // Deserialize and unwrap
    let (parsed, header_size) = V2Header::from_bytes(&bytes, &alice).unwrap();
    assert_eq!(header_size, bytes.len());
    assert_eq!(parsed.version, 0x0002);
    assert_eq!(parsed.flags, 0x02);
    assert_eq!(parsed.cek, Some(cek));
    assert_eq!(parsed.content_nonce, header.content_nonce);
}

#[test]
fn test_v2_header_multi_recipient() {
    let alice = UserKeyBundle::generate().unwrap();
    let bob = UserKeyBundle::generate().unwrap();
    let charlie = UserKeyBundle::generate().unwrap();

    let recipients = vec![
        alice.public_bundle(),
        bob.public_bundle(),
        charlie.public_bundle(),
    ];
    let (header, cek) = V2Header::create(&recipients, 0x01).unwrap();
    assert_eq!(header.recipients.len(), 3);

    let bytes = header.to_bytes().unwrap();

    // Each recipient can parse and decrypt
    let (parsed_alice, _) = V2Header::from_bytes(&bytes, &alice).unwrap();
    assert_eq!(parsed_alice.cek, Some(cek));

    let (parsed_bob, _) = V2Header::from_bytes(&bytes, &bob).unwrap();
    assert_eq!(parsed_bob.cek, Some(cek));

    let (parsed_charlie, _) = V2Header::from_bytes(&bytes, &charlie).unwrap();
    assert_eq!(parsed_charlie.cek, Some(cek));
}

#[test]
fn test_v2_header_wrong_user_rejected() {
    let alice = UserKeyBundle::generate().unwrap();
    let eve = UserKeyBundle::generate().unwrap();

    let recipients = vec![alice.public_bundle()];
    let (header, _cek) = V2Header::create(&recipients, 0x02).unwrap();
    let bytes = header.to_bytes().unwrap();

    // Eve tries to parse — should fail (no matching key_id)
    let result = V2Header::from_bytes(&bytes, &eve);
    assert!(result.is_err());
}

#[test]
fn test_v2_header_tampered_hmac_rejected() {
    let alice = UserKeyBundle::generate().unwrap();

    let recipients = vec![alice.public_bundle()];
    let (header, _cek) = V2Header::create(&recipients, 0x02).unwrap();
    let mut bytes = header.to_bytes().unwrap();

    // Tamper with the last byte (inside HMAC)
    let len = bytes.len();
    bytes[len - 1] ^= 0xFF;

    let result = V2Header::from_bytes(&bytes, &alice);
    assert!(result.is_err(), "tampered HMAC should be rejected");
}

#[test]
fn test_v2_header_tampered_ciphertext_rejected() {
    let alice = UserKeyBundle::generate().unwrap();

    let recipients = vec![alice.public_bundle()];
    let (header, _cek) = V2Header::create(&recipients, 0x02).unwrap();
    let mut bytes = header.to_bytes().unwrap();

    // Tamper with a byte in the middle (recipient block area)
    bytes[100] ^= 0xFF;

    let result = V2Header::from_bytes(&bytes, &alice);
    assert!(result.is_err(), "tampered ciphertext should be rejected");
}

#[test]
fn test_different_ceks_per_file() {
    let alice = UserKeyBundle::generate().unwrap();
    let recipients = vec![alice.public_bundle()];

    // Create two headers — should have different CEKs
    let (_h1, cek1) = V2Header::create(&recipients, 0x02).unwrap();
    let (_h2, cek2) = V2Header::create(&recipients, 0x02).unwrap();

    assert_ne!(cek1, cek2, "each file should have a unique CEK");
}

#[test]
fn test_header_size_scales_with_recipients() {
    let users: Vec<UserKeyBundle> = (0..5)
        .map(|_| UserKeyBundle::generate().unwrap())
        .collect();

    for n in 1..=5 {
        let recipients: Vec<_> = users[..n].iter().map(|u| u.public_bundle()).collect();
        let (header, _) = V2Header::create(&recipients, 0x02).unwrap();
        let bytes = header.to_bytes().unwrap();
        println!("  {n} recipients: {} bytes header", bytes.len());

        // Verify each recipient can decrypt
        for (i, user) in users[..n].iter().enumerate() {
            let (parsed, _) = V2Header::from_bytes(&bytes, user).unwrap();
            assert!(parsed.cek.is_some(), "recipient {i} should unwrap CEK");
        }
    }
}

// === Password recipient tests ===

#[test]
fn test_password_wrap_unwrap() {
    let cek: [u8; 32] = [0x99; 32];
    let password = "MySecretPassword123";

    let block = recipient::wrap_cek_password(&cek, password).unwrap();
    assert_eq!(block.block_type, recipient::BLOCK_TYPE_PASSWORD);
    assert_eq!(block.wrapped_cek.len(), 40);
    assert!(block.pqc_ciphertext.is_empty()); // no PQC for password blocks

    let recovered = recipient::unwrap_cek_password(&block, password).unwrap();
    assert_eq!(recovered, cek);
}

#[test]
fn test_password_wrong_password_rejected() {
    let cek: [u8; 32] = [0x99; 32];
    let block = recipient::wrap_cek_password(&cek, "correct-password").unwrap();

    let result = recipient::unwrap_cek_password(&block, "wrong-password");
    assert!(result.is_err());
}

#[test]
fn test_password_block_serialization() {
    let cek: [u8; 32] = [0xBB; 32];
    let block = recipient::wrap_cek_password(&cek, "test-pass").unwrap();

    let bytes = block.to_bytes();
    let (recovered_block, consumed) = RecipientBlock::from_bytes(&bytes).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(recovered_block.block_type, recipient::BLOCK_TYPE_PASSWORD);

    let recovered_cek = recipient::unwrap_cek_password(&recovered_block, "test-pass").unwrap();
    assert_eq!(recovered_cek, cek);
}

#[test]
fn test_mixed_recipients_pubkey_and_password() {
    // Alice has a key pair, Bob just gets a password
    let alice = UserKeyBundle::generate().unwrap();

    // Create header with both recipient types
    let recipients = vec![alice.public_bundle()];
    let (mut header, cek) = V2Header::create(&recipients, 0x02).unwrap();

    // Add a password recipient block for the same CEK
    let password_block = recipient::wrap_cek_password(&cek, "share-password").unwrap();
    header.recipients.push(password_block);

    let bytes = header.to_bytes().unwrap();

    // Alice decrypts with her key pair
    let (parsed_alice, _) = V2Header::from_bytes(&bytes, &alice).unwrap();
    assert_eq!(parsed_alice.cek, Some(cek));

    // Bob decrypts with just the password
    let (parsed_bob, _) = V2Header::from_bytes_password(&bytes, "share-password").unwrap();
    assert_eq!(parsed_bob.cek, Some(cek));

    // Wrong password fails
    let result = V2Header::from_bytes_password(&bytes, "wrong");
    assert!(result.is_err());
}

#[test]
fn test_file_shared_with_multiple_passwords() {
    // One file, multiple password recipients (e.g., different share links)
    let alice = UserKeyBundle::generate().unwrap();
    let recipients = vec![alice.public_bundle()];
    let (mut header, cek) = V2Header::create(&recipients, 0x02).unwrap();

    // Add multiple password recipients
    header.recipients.push(recipient::wrap_cek_password(&cek, "password-for-bob").unwrap());
    header.recipients.push(recipient::wrap_cek_password(&cek, "password-for-charlie").unwrap());

    let bytes = header.to_bytes().unwrap();

    // All three access methods work
    let (p1, _) = V2Header::from_bytes(&bytes, &alice).unwrap();
    assert_eq!(p1.cek, Some(cek));

    let (p2, _) = V2Header::from_bytes_password(&bytes, "password-for-bob").unwrap();
    assert_eq!(p2.cek, Some(cek));

    let (p3, _) = V2Header::from_bytes_password(&bytes, "password-for-charlie").unwrap();
    assert_eq!(p3.cek, Some(cek));

    // Revoked password fails
    assert!(V2Header::from_bytes_password(&bytes, "password-for-dave").is_err());
}

#[test]
fn test_password_only_no_pubkey() {
    // File encrypted with ONLY a password — no key pairs at all
    let cek: [u8; 32] = [0xDD; 32];
    let mut content_nonce = [0u8; 12];
    aws_lc_rs::rand::fill(&mut content_nonce).unwrap();

    let pw_block = recipient::wrap_cek_password(&cek, "standalone-password").unwrap();

    let header = V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce,
        recipients: vec![pw_block],
        cek: Some(cek),
    };

    let bytes = header.to_bytes().unwrap();
    println!("  Password-only header: {} bytes", bytes.len());

    // Decrypt with password
    let (parsed, _) = V2Header::from_bytes_password(&bytes, "standalone-password").unwrap();
    assert_eq!(parsed.cek, Some(cek));
}

#[test]
fn test_add_recipient_without_reencrypt() {
    // Simulate: file exists with Alice. Add Bob without touching content.
    let alice = UserKeyBundle::generate().unwrap();
    let bob = UserKeyBundle::generate().unwrap();

    // Original: only Alice
    let recipients = vec![alice.public_bundle()];
    let (header, cek) = V2Header::create(&recipients, 0x02).unwrap();
    let original_bytes = header.to_bytes().unwrap();

    // Alice reads the CEK
    let (parsed, _) = V2Header::from_bytes(&original_bytes, &alice).unwrap();
    let recovered_cek = parsed.cek.unwrap();
    assert_eq!(recovered_cek, cek);

    // Now add Bob: wrap the SAME CEK for Bob, rebuild header
    let mut updated_header = V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce: header.content_nonce, // keep same nonce
        recipients: header.recipients,
        cek: Some(cek),
    };
    updated_header.recipients.push(
        recipient::wrap_cek_hybrid(&cek, &bob.public_bundle()).unwrap()
    );

    let updated_bytes = updated_header.to_bytes().unwrap();

    // Both can decrypt — content was never re-encrypted
    let (p_alice, _) = V2Header::from_bytes(&updated_bytes, &alice).unwrap();
    assert_eq!(p_alice.cek, Some(cek));

    let (p_bob, _) = V2Header::from_bytes(&updated_bytes, &bob).unwrap();
    assert_eq!(p_bob.cek, Some(cek));
}

// === Real file encryption tests ===

const TEST_PDF: &[u8] = include_bytes!("../../testdata/test.pdf");

use std::time::Instant;

/// Write a bash script that tests decryption using the production binary.
fn write_decrypt_script(dir: &str, passwords: &[&str], files: &[(&str, &str)]) {
    let mut script = String::from("#!/bin/bash\n");
    script.push_str("# Auto-generated decryption test script\n");
    script.push_str(&format!("# Generated: {}\n", chrono_now()));
    script.push_str("set -e\n\n");
    script.push_str("SCRIPT_DIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n");
    script.push_str("TESTDATA_DIR=\"$(cd \"$SCRIPT_DIR\" && while [ ! -f ncryptor-sample ] && [ \"$PWD\" != / ]; do cd ..; done; pwd)\"\n");
    script.push_str("BIN=\"$TESTDATA_DIR/ncryptor-sample\"\n\n");

    script.push_str("if [ ! -x \"$BIN\" ]; then\n");
    script.push_str("  echo \"ERROR: Binary not found at $BIN\"\n");
    script.push_str("  echo \"Run: cargo build --release && cp target/release/ncryptor-sample testdata/\"\n");
    script.push_str("  exit 1\n");
    script.push_str("fi\n\n");

    script.push_str("echo \"=== nCryptor v2 Decryption Test ===\"\n");
    script.push_str("echo \"Directory: $SCRIPT_DIR\"\n");
    script.push_str("echo \"Binary:    $BIN\"\n");

    if !passwords.is_empty() {
        script.push_str("echo \"Passwords:\"\n");
        for pw in passwords {
            script.push_str(&format!("echo \"  - {pw}\"\n"));
        }
    }
    script.push_str("echo \"\"\n\n");

    // List encrypted files
    script.push_str("echo \"--- Encrypted files ---\"\n");
    script.push_str("find \"$SCRIPT_DIR\" \\( -name '*.nc' -o -name '*.c9r' \\) -not -name 'dir.c9r' -exec ls -lh {} \\; 2>/dev/null || true\n");
    script.push_str("echo \"\"\n\n");

    // Inspect each file with the binary
    script.push_str("echo \"--- File info (via ncryptor-sample info) ---\"\n");
    script.push_str("for f in $(find \"$SCRIPT_DIR\" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do\n");
    script.push_str("  [ -f \"$f\" ] || continue\n");
    script.push_str("  \"$BIN\" info \"$f\"\n");
    script.push_str("  echo \"\"\n");
    script.push_str("done\n\n");

    // File mapping
    if !files.is_empty() {
        script.push_str("echo \"--- File mapping ---\"\n");
        for (enc_name, plain_name) in files {
            script.push_str(&format!("echo \"  {enc_name} → {plain_name}\"\n"));
        }
        script.push_str("echo \"\"\n\n");
    }

    // Decrypt with each password
    script.push_str("TMPDIR=$(mktemp -d)\n");
    script.push_str("PASS=0\n");
    script.push_str("FAIL=0\n\n");

    for pw in passwords {
        script.push_str(&format!("echo \"--- Decrypt with password: {pw} ---\"\n"));
        script.push_str("for f in $(find \"$SCRIPT_DIR\" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do\n");
        script.push_str("  [ -f \"$f\" ] || continue\n");
        script.push_str("  BASENAME=$(basename \"$f\")\n");
        script.push_str(&format!("  OUTFILE=\"$TMPDIR/${{BASENAME}}.{pw}.decrypted\"\n"));
        script.push_str(&format!("  if \"$BIN\" decrypt \"$f\" \"$OUTFILE\" --password \"{pw}\"; then\n"));
        script.push_str("    SIZE=$(wc -c < \"$OUTFILE\" | tr -d ' ')\n");
        script.push_str("    echo \"  ✓ $BASENAME → $SIZE bytes\"\n");

        // If we know the original file, verify content
        if !files.is_empty() {
            script.push_str("    # Verify content if original exists in testdata\n");
            for (enc_name, plain_name) in files {
                script.push_str(&format!(
                    "    if [ \"$BASENAME\" = \"{enc_name}\" ] && [ -f \"$TESTDATA_DIR/{plain_name}\" ]; then\n"
                ));
                script.push_str(&format!(
                    "      if diff -q \"$OUTFILE\" \"$TESTDATA_DIR/{plain_name}\" > /dev/null 2>&1; then\n"
                ));
                script.push_str(&format!(
                    "        echo \"    ✓ Content matches {plain_name}\"\n"
                ));
                script.push_str("      else\n");
                script.push_str(&format!(
                    "        echo \"    ✗ Content DIFFERS from {plain_name}\"\n"
                ));
                script.push_str("        FAIL=$((FAIL+1))\n");
                script.push_str("      fi\n");
                script.push_str("    fi\n");
            }
        }

        script.push_str("    PASS=$((PASS+1))\n");
        script.push_str("  else\n");
        script.push_str("    echo \"  ✗ $BASENAME FAILED\"\n");
        script.push_str("    FAIL=$((FAIL+1))\n");
        script.push_str("  fi\n");
        script.push_str("done\n");
        script.push_str("echo \"\"\n\n");
    }

    // Test wrong password is rejected
    script.push_str("echo \"--- Verify wrong password rejected ---\"\n");
    script.push_str("for f in $(find \"$SCRIPT_DIR\" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do\n");
    script.push_str("  [ -f \"$f\" ] || continue\n");
    script.push_str("  BASENAME=$(basename \"$f\")\n");
    script.push_str("  if \"$BIN\" decrypt \"$f\" \"$TMPDIR/should_fail\" --password \"WRONG-PASSWORD-12345\" 2>/dev/null; then\n");
    script.push_str("    echo \"  ✗ $BASENAME: WRONG password was ACCEPTED (security failure!)\"\n");
    script.push_str("    FAIL=$((FAIL+1))\n");
    script.push_str("  else\n");
    script.push_str("    echo \"  ✓ $BASENAME: wrong password correctly rejected\"\n");
    script.push_str("    PASS=$((PASS+1))\n");
    script.push_str("  fi\n");
    script.push_str("  break  # only need to test one file\n");
    script.push_str("done\n");
    script.push_str("echo \"\"\n\n");

    // Re-encrypt test: decrypt then re-encrypt, verify roundtrip
    if let Some(pw) = passwords.first() {
        script.push_str("echo \"--- Re-encrypt roundtrip test ---\"\n");
        script.push_str("for f in $(find \"$SCRIPT_DIR\" -name '*.nc' -o -name '*.c9r' -not -name 'dir.c9r' 2>/dev/null | sort); do\n");
        script.push_str("  [ -f \"$f\" ] || continue\n");
        script.push_str("  BASENAME=$(basename \"$f\")\n");
        script.push_str(&format!("  \"$BIN\" decrypt \"$f\" \"$TMPDIR/roundtrip_plain\" --password \"{pw}\"\n"));
        script.push_str(&format!("  \"$BIN\" encrypt \"$TMPDIR/roundtrip_plain\" \"$TMPDIR/roundtrip_enc\" --password \"{pw}\"\n"));
        script.push_str(&format!("  \"$BIN\" decrypt \"$TMPDIR/roundtrip_enc\" \"$TMPDIR/roundtrip_verify\" --password \"{pw}\"\n"));
        script.push_str("  if diff -q \"$TMPDIR/roundtrip_plain\" \"$TMPDIR/roundtrip_verify\" > /dev/null 2>&1; then\n");
        script.push_str("    echo \"  ✓ $BASENAME: decrypt → re-encrypt → decrypt roundtrip OK\"\n");
        script.push_str("    PASS=$((PASS+1))\n");
        script.push_str("  else\n");
        script.push_str("    echo \"  ✗ $BASENAME: roundtrip FAILED\"\n");
        script.push_str("    FAIL=$((FAIL+1))\n");
        script.push_str("  fi\n");
        script.push_str("  break  # only need to test one file\n");
        script.push_str("done\n");
        script.push_str("echo \"\"\n\n");
    }

    // Summary
    script.push_str("# Cleanup\n");
    script.push_str("rm -rf \"$TMPDIR\"\n\n");
    script.push_str("echo \"=== Results: $PASS passed, $FAIL failed ===\"\n");
    script.push_str("if [ $FAIL -gt 0 ]; then\n");
    script.push_str("  exit 1\n");
    script.push_str("fi\n");

    let script_path = format!("{}/test_decrypt.sh", dir);
    std::fs::write(&script_path, &script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn chrono_now() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    format!("{now}")
}

/// Helper: encrypt bytes with v2 header + v1-style content chunks.
fn v2_encrypt_file(plaintext: &[u8], header: &V2Header) -> Result<Vec<u8>, String> {
    let cek = header.cek.ok_or("CEK not set")?;

    // Build v2 header bytes
    let mut output = header.to_bytes()?;

    // Encrypt content with CEK using v1 stream (AES-256-CTR + HMAC chunks)
    // We reuse the v1 encrypt but with the v2 CEK as the encrypt key
    // and a derived mac key = HMAC-SHA256(CEK, "mac")
    let mac_key = derive_mac_key(&cek);
    crate::stream::encrypt_file_simple(plaintext, &mut output, &cek, &mac_key)?;

    Ok(output)
}

/// Helper: decrypt v2 encrypted file.
fn v2_decrypt_file(encrypted: &[u8], header: &V2Header, header_size: usize) -> Result<Vec<u8>, String> {
    let cek = header.cek.ok_or("CEK not set")?;
    let mac_key = derive_mac_key(&cek);
    crate::stream::decrypt_file(&encrypted[header_size..], &cek, &mac_key)
}

/// Derive a MAC key from the CEK for content authentication.
fn derive_mac_key(cek: &[u8; 32]) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, cek);
    let tag = hmac::sign(&key, b"SafeSync-v2-MAC-Key");
    let mut mac_key = [0u8; 32];
    mac_key.copy_from_slice(&tag.as_ref()[..32]);
    mac_key
}

#[test]
fn test_encrypt_decrypt_real_pdf_with_keypair() {
    let t0 = Instant::now();
    let alice = UserKeyBundle::generate().unwrap();
    let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let recipients = vec![alice.public_bundle()];

    let t1 = Instant::now();
    let (header, cek) = V2Header::create(&recipients, 0x02).unwrap();
    let encrypted = v2_encrypt_file(TEST_PDF, &header).unwrap();
    let encrypt_ms = t1.elapsed().as_secs_f64() * 1000.0;

    assert!(encrypted.len() > TEST_PDF.len());
    assert_ne!(&encrypted[..4], b"%PDF");

    let t2 = Instant::now();
    let (parsed, header_size) = V2Header::from_bytes(&encrypted, &alice).unwrap();
    let decrypted = v2_decrypt_file(&encrypted, &parsed, header_size).unwrap();
    let decrypt_ms = t2.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(decrypted, TEST_PDF);
    assert_eq!(&decrypted[..4], b"%PDF");

    println!("  [PERF] PDF keypair (hybrid PQC) — {} bytes", TEST_PDF.len());
    println!("    Keygen (P-384 + ML-KEM-1024): {keygen_ms:.2} ms");
    println!("    Encrypt (header + content):   {encrypt_ms:.2} ms");
    println!("    Decrypt (unwrap + content):   {decrypt_ms:.2} ms");
    println!("    Size: {} → {} bytes (+{} overhead)",
        TEST_PDF.len(), encrypted.len(), encrypted.len() - TEST_PDF.len());
}

#[test]
fn test_encrypt_decrypt_real_pdf_with_password() {
    let cek: [u8; 32] = {
        let mut k = [0u8; 32];
        aws_lc_rs::rand::fill(&mut k).unwrap();
        k
    };
    let mut content_nonce = [0u8; 12];
    aws_lc_rs::rand::fill(&mut content_nonce).unwrap();

    let t0 = Instant::now();
    let pw_block = recipient::wrap_cek_password(&cek, "ShareThis2024").unwrap();
    let wrap_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let header = V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce,
        recipients: vec![pw_block],
        cek: Some(cek),
    };

    let t1 = Instant::now();
    let encrypted = v2_encrypt_file(TEST_PDF, &header).unwrap();
    let encrypt_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let (parsed, header_size) = V2Header::from_bytes_password(&encrypted, "ShareThis2024").unwrap();
    let decrypted = v2_decrypt_file(&encrypted, &parsed, header_size).unwrap();
    let decrypt_ms = t2.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(decrypted, TEST_PDF);

    println!("  [PERF] PDF password-only — {} bytes", TEST_PDF.len());
    println!("    PBKDF2 wrap (600k iters):  {wrap_ms:.2} ms");
    println!("    Encrypt (header + content): {encrypt_ms:.2} ms");
    println!("    Decrypt (PBKDF2 + content): {decrypt_ms:.2} ms");
    println!("    Size: {} → {} bytes (+{} overhead)",
        TEST_PDF.len(), encrypted.len(), encrypted.len() - TEST_PDF.len());
}

#[test]
fn test_pdf_same_file_multiple_passwords_over_time() {
    // Simulate: file encrypted once, passwords added at different times
    // Content is NEVER re-encrypted — only the header changes

    let alice = UserKeyBundle::generate().unwrap();
    let recipients = vec![alice.public_bundle()];
    let (header, cek) = V2Header::create(&recipients, 0x02).unwrap();

    // Encrypt file content ONCE
    let mac_key = derive_mac_key(&cek);
    let header_bytes_original = header.to_bytes().unwrap();
    let mut encrypted_content = Vec::new();
    crate::stream::encrypt_file_simple(TEST_PDF, &mut encrypted_content, &cek, &mac_key).unwrap();

    // Time T=0: Only Alice has access
    let mut full_file_t0 = header_bytes_original.clone();
    full_file_t0.extend_from_slice(&encrypted_content);

    let (p, hs) = V2Header::from_bytes(&full_file_t0, &alice).unwrap();
    let dec = v2_decrypt_file(&full_file_t0, &p, hs).unwrap();
    assert_eq!(dec, TEST_PDF);

    // Time T=1: Add password for Bob (header rewrite, content untouched)
    let mut header_t1 = V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce: header.content_nonce,
        recipients: header.recipients.clone(),
        cek: Some(cek),
    };
    header_t1.recipients.push(
        recipient::wrap_cek_password(&cek, "bob-password-2024").unwrap(),
    );
    let mut full_file_t1 = header_t1.to_bytes().unwrap();
    full_file_t1.extend_from_slice(&encrypted_content); // SAME content bytes

    // Bob decrypts with password
    let (p, hs) = V2Header::from_bytes_password(&full_file_t1, "bob-password-2024").unwrap();
    let dec = v2_decrypt_file(&full_file_t1, &p, hs).unwrap();
    assert_eq!(dec, TEST_PDF);

    // Alice still works
    let (p, hs) = V2Header::from_bytes(&full_file_t1, &alice).unwrap();
    let dec = v2_decrypt_file(&full_file_t1, &p, hs).unwrap();
    assert_eq!(dec, TEST_PDF);

    // Time T=2: Add another password for Charlie
    let mut header_t2 = V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce: header.content_nonce,
        recipients: header_t1.recipients.clone(),
        cek: Some(cek),
    };
    header_t2.recipients.push(
        recipient::wrap_cek_password(&cek, "charlie-temp-access").unwrap(),
    );
    let mut full_file_t2 = header_t2.to_bytes().unwrap();
    full_file_t2.extend_from_slice(&encrypted_content); // STILL same content

    // All three work on the same encrypted content
    let (p, hs) = V2Header::from_bytes(&full_file_t2, &alice).unwrap();
    assert_eq!(v2_decrypt_file(&full_file_t2, &p, hs).unwrap(), TEST_PDF);

    let (p, hs) = V2Header::from_bytes_password(&full_file_t2, "bob-password-2024").unwrap();
    assert_eq!(v2_decrypt_file(&full_file_t2, &p, hs).unwrap(), TEST_PDF);

    let (p, hs) = V2Header::from_bytes_password(&full_file_t2, "charlie-temp-access").unwrap();
    assert_eq!(v2_decrypt_file(&full_file_t2, &p, hs).unwrap(), TEST_PDF);

    // Time T=3: Revoke Bob — rebuild header WITHOUT Bob's password block
    let remaining: Vec<_> = header_t2.recipients.into_iter()
        .filter(|b| {
            if b.block_type == recipient::BLOCK_TYPE_PASSWORD {
                // Try unwrapping with Bob's password — if it works, skip this block
                recipient::unwrap_cek_password(b, "bob-password-2024").is_err()
            } else {
                true // keep non-password blocks
            }
        })
        .collect();

    let header_t3 = V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce: header.content_nonce,
        recipients: remaining,
        cek: Some(cek),
    };
    let mut full_file_t3 = header_t3.to_bytes().unwrap();
    full_file_t3.extend_from_slice(&encrypted_content); // STILL same content

    // Alice and Charlie still work
    let (p, hs) = V2Header::from_bytes(&full_file_t3, &alice).unwrap();
    assert_eq!(v2_decrypt_file(&full_file_t3, &p, hs).unwrap(), TEST_PDF);

    let (p, hs) = V2Header::from_bytes_password(&full_file_t3, "charlie-temp-access").unwrap();
    assert_eq!(v2_decrypt_file(&full_file_t3, &p, hs).unwrap(), TEST_PDF);

    // Bob is revoked
    assert!(V2Header::from_bytes_password(&full_file_t3, "bob-password-2024").is_err());

    println!("  PDF multi-password over time: content encrypted once, header rewritten 3 times");
    println!("  Content size: {} bytes (never changed)", encrypted_content.len());
    println!("  Header sizes: T0={}, T1={}, T2={}, T3={}",
        header_bytes_original.len(),
        header_t1.to_bytes().unwrap().len(),
        // header_t2 was consumed, use T3 instead
        full_file_t3.len() - encrypted_content.len(),
        full_file_t3.len() - encrypted_content.len(),
    );
}

#[test]
fn test_encrypted_pdf_written_to_disk() {
    use std::io::Write;

    let t0 = Instant::now();
    let alice = UserKeyBundle::generate().unwrap();
    let recipients = vec![alice.public_bundle()];
    let (mut header, cek) = V2Header::create(&recipients, 0x02).unwrap();

    header.recipients.push(
        recipient::wrap_cek_password(&cek, "disk-test-password").unwrap(),
    );

    let encrypted = v2_encrypt_file(TEST_PDF, &header).unwrap();
    let encrypt_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Write with dated path including password in folder name
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let dir_name = format!("testdata/disk_test_{now}_pw=disk-test-password");
    std::fs::create_dir_all(&dir_name).unwrap();
    let dated_name = format!("{dir_name}/test.pdf.nc");
    let path = std::path::Path::new(&dated_name);
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(&encrypted).unwrap();
    drop(f);

    // Also write the standard name for easy reference
    let standard_path = std::path::Path::new("testdata/test.pdf.nc");
    std::fs::write(standard_path, &encrypted).unwrap();

    // Read back from disk
    let from_disk = std::fs::read(path).unwrap();
    assert_eq!(from_disk, encrypted);

    // Decrypt with password
    let t1 = Instant::now();
    let (parsed, header_size) = V2Header::from_bytes_password(&from_disk, "disk-test-password").unwrap();
    let decrypted = v2_decrypt_file(&from_disk, &parsed, header_size).unwrap();
    let pw_decrypt_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(decrypted, TEST_PDF);

    // Decrypt with key pair
    let t2 = Instant::now();
    let (parsed2, header_size2) = V2Header::from_bytes(&from_disk, &alice).unwrap();
    let decrypted2 = v2_decrypt_file(&from_disk, &parsed2, header_size2).unwrap();
    let pk_decrypt_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(decrypted2, TEST_PDF);

    // Write decrypt script
    write_decrypt_script(
        &dir_name,
        &["disk-test-password"],
        &[("test.pdf.nc", "test.pdf")],
    );

    println!("  [PERF] Encrypted PDF on disk: {}", path.display());
    println!("    Original:          {} bytes", TEST_PDF.len());
    println!("    Encrypted:         {} bytes (+{} overhead)", encrypted.len(), encrypted.len() - TEST_PDF.len());
    println!("    Encrypt time:      {encrypt_ms:.2} ms");
    println!("    Decrypt (password): {pw_decrypt_ms:.2} ms");
    println!("    Decrypt (keypair):  {pk_decrypt_ms:.2} ms");
    println!("    Script: {dir_name}/test_decrypt.sh");
}

#[test]
fn test_encrypted_filename_on_disk() {
    // Encrypt a file with an encrypted filename (like Cryptomator .c9r)
    use std::io::Write;

    let alice = UserKeyBundle::generate().unwrap();
    let recipients = vec![alice.public_bundle()];
    let (mut header, cek) = V2Header::create(&recipients, 0x02).unwrap();
    header.recipients.push(
        recipient::wrap_cek_password(&cek, "filename-test").unwrap(),
    );

    let original_filename = "test.pdf";

    // Encrypt the filename using AES-SIV (v1 filename encryption)
    let dir_id = ""; // root directory
    let ek = cek; // use CEK as the filename encryption key
    let mac_key = derive_mac_key(&cek);
    let encrypted_filename = crate::filename::encrypt_filename(
        original_filename, dir_id, &ek, &mac_key,
    ).unwrap();

    // Encrypt content
    let encrypted = v2_encrypt_file(TEST_PDF, &header).unwrap();

    // Write to disk with encrypted filename, password in folder name
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let dir_path = format!("testdata/enc_filename_{now}_pw=filename-test");
    std::fs::create_dir_all(&dir_path).unwrap();

    let enc_file_path = format!("{}/{}", dir_path, encrypted_filename);
    std::fs::write(&enc_file_path, &encrypted).unwrap();

    // Write manifest with all passwords
    let manifest = format!(
        "original_filename: {}\nencrypted_filename: {}\npassword: filename-test\ndir_id: {}\n",
        original_filename, encrypted_filename, dir_id
    );
    std::fs::write(format!("{}/manifest.txt", dir_path), &manifest).unwrap();

    // Verify: read encrypted file, decrypt filename, decrypt content
    let from_disk = std::fs::read(&enc_file_path).unwrap();

    // Decrypt filename
    let decrypted_filename = crate::filename::decrypt_filename(
        &encrypted_filename, dir_id, &ek, &mac_key,
    ).unwrap();
    assert_eq!(decrypted_filename, original_filename);

    // Decrypt content with password
    let (parsed, header_size) = V2Header::from_bytes_password(&from_disk, "filename-test").unwrap();
    let decrypted = v2_decrypt_file(&from_disk, &parsed, header_size).unwrap();
    assert_eq!(decrypted, TEST_PDF);

    // Write decrypt script
    write_decrypt_script(
        &dir_path,
        &["filename-test"],
        &[(&encrypted_filename, original_filename)],
    );

    println!("  [DISK] Encrypted filename test:");
    println!("    Directory: {dir_path}/");
    println!("    Original:  {original_filename}");
    println!("    Encrypted: {encrypted_filename}");
    println!("    File size: {} → {} bytes", TEST_PDF.len(), encrypted.len());
    println!("    Script: {dir_path}/test_decrypt.sh");
}

#[test]
fn test_full_vault_structure_on_disk() {
    // Create a mini vault with multiple encrypted files and encrypted filenames
    use std::io::Write;

    let t0 = Instant::now();
    let alice = UserKeyBundle::generate().unwrap();
    let bob = UserKeyBundle::generate().unwrap();
    let recipients = vec![alice.public_bundle(), bob.public_bundle()];

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let vault_dir = format!("testdata/full_vault_{now}_pw1=vault-password_pw2=share-link-pw");
    let data_dir = format!("{}/d", vault_dir);

    // Create directory structure
    std::fs::create_dir_all(&data_dir).unwrap();

    // Root directory ID and path
    let root_dir_id = "";
    let root_dir_path = crate::dirpath::dir_id_to_path(
        root_dir_id,
        &alice.public_bundle().key_id[..32].try_into().unwrap(),
        &bob.public_bundle().key_id[..32].try_into().unwrap(),
    ).unwrap();
    let root_data_path = format!("{}/{}", data_dir, root_dir_path);
    std::fs::create_dir_all(&root_data_path).unwrap();

    // Encrypt 3 files with different names
    let files = vec![
        ("test.pdf", TEST_PDF.to_vec()),
        ("readme.txt", b"This is a secret readme file.".to_vec()),
        ("data.bin", vec![0xAB; 50_000]),
    ];

    let mut total_encrypt_ms = 0.0;
    let mut file_mappings: Vec<(String, String)> = Vec::new();
    for (name, content) in &files {
        let t = Instant::now();

        let (mut header, cek) = V2Header::create(&recipients, 0x02).unwrap();
        header.recipients.push(
            recipient::wrap_cek_password(&cek, "vault-password").unwrap(),
        );
        header.recipients.push(
            recipient::wrap_cek_password(&cek, "share-link-pw").unwrap(),
        );

        let mac_key = derive_mac_key(&cek);
        let enc_name = crate::filename::encrypt_filename(
            name, root_dir_id, &cek, &mac_key,
        ).unwrap();

        let encrypted = v2_encrypt_file(content, &header).unwrap();
        std::fs::write(format!("{}/{}", root_data_path, enc_name), &encrypted).unwrap();

        file_mappings.push((enc_name.clone(), name.to_string()));

        let ms = t.elapsed().as_secs_f64() * 1000.0;
        total_encrypt_ms += ms;
        println!("    {name} ({} bytes) → {enc_name} ({} bytes) [{ms:.2} ms]", content.len(), encrypted.len());
    }

    // Verify: decrypt each file with password 1
    println!("  Decrypting with password 'vault-password':");
    let mut total_decrypt_ms = 0.0;
    for entry in std::fs::read_dir(&root_data_path).unwrap() {
        let entry = entry.unwrap();
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".c9r") { continue; }

        let t = Instant::now();
        let from_disk = std::fs::read(entry.path()).unwrap();
        let (parsed, hs) = V2Header::from_bytes_password(&from_disk, "vault-password").unwrap();
        let decrypted = v2_decrypt_file(&from_disk, &parsed, hs).unwrap();

        let cek = parsed.cek.unwrap();
        let mac_key = derive_mac_key(&cek);
        let plain_name = crate::filename::decrypt_filename(&fname, root_dir_id, &cek, &mac_key).unwrap();

        let ms = t.elapsed().as_secs_f64() * 1000.0;
        total_decrypt_ms += ms;
        println!("    {fname} → {plain_name} ({} bytes) [{ms:.2} ms]", decrypted.len());
    }

    // Verify: decrypt each file with password 2
    println!("  Decrypting with password 'share-link-pw':");
    let mut total_decrypt2_ms = 0.0;
    for entry in std::fs::read_dir(&root_data_path).unwrap() {
        let entry = entry.unwrap();
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".c9r") { continue; }

        let t = Instant::now();
        let from_disk = std::fs::read(entry.path()).unwrap();
        let (parsed, hs) = V2Header::from_bytes_password(&from_disk, "share-link-pw").unwrap();
        let decrypted = v2_decrypt_file(&from_disk, &parsed, hs).unwrap();

        let cek = parsed.cek.unwrap();
        let mac_key = derive_mac_key(&cek);
        let plain_name = crate::filename::decrypt_filename(&fname, root_dir_id, &cek, &mac_key).unwrap();

        let ms = t.elapsed().as_secs_f64() * 1000.0;
        total_decrypt2_ms += ms;
        println!("    {fname} → {plain_name} ({} bytes) [{ms:.2} ms]", decrypted.len());
    }

    // Verify: Alice and Bob keypairs also work
    for entry in std::fs::read_dir(&root_data_path).unwrap() {
        let entry = entry.unwrap();
        let fname = entry.file_name().to_string_lossy().to_string();
        if !fname.ends_with(".c9r") { continue; }

        let from_disk = std::fs::read(entry.path()).unwrap();
        let (p_a, hs_a) = V2Header::from_bytes(&from_disk, &alice).unwrap();
        assert!(p_a.cek.is_some());
        let (p_b, hs_b) = V2Header::from_bytes(&from_disk, &bob).unwrap();
        assert!(p_b.cek.is_some());
    }

    // Write decrypt script in the vault data directory
    let mappings_ref: Vec<(&str, &str)> = file_mappings.iter()
        .map(|(e, p)| (e.as_str(), p.as_str()))
        .collect();
    write_decrypt_script(
        &root_data_path,
        &["vault-password", "share-link-pw"],
        &mappings_ref,
    );

    // Also write a top-level script in the vault root
    write_decrypt_script(
        &vault_dir,
        &["vault-password", "share-link-pw"],
        &mappings_ref,
    );

    println!("  [PERF] Full vault with {} files:", files.len());
    println!("    Vault path: {vault_dir}/");
    println!("    Total encrypt:          {total_encrypt_ms:.2} ms");
    println!("    Total decrypt (pw1):    {total_decrypt_ms:.2} ms");
    println!("    Total decrypt (pw2):    {total_decrypt2_ms:.2} ms");
    println!("    Recipients: 2 keypairs (PQC hybrid) + 2 passwords");
    println!("    Script: {vault_dir}/test_decrypt.sh");
}
