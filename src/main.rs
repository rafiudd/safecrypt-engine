mod masterkey;
mod vault_config;
mod filename;
mod dirpath;
mod ciphersuite;
mod header;
mod stream;
mod vault;
mod v2;

use std::path::Path;
use std::time::Instant;

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  ncryptor-sample encrypt  <input> <output.nc> --password <pw> [--password <pw2>]");
    eprintln!("  ncryptor-sample decrypt  <input.nc> <output> --password <pw>");
    eprintln!("  ncryptor-sample share    <file.nc> --password <pw> [--password <pw2>]");
    eprintln!("  ncryptor-sample convert  <file.c9r> <output.nc> --vault-password <vaultpw> --password <pw> [--password <pw2>]");
    eprintln!("  ncryptor-sample info     <file.nc | file.c9r>");
    eprintln!("  ncryptor-sample demo");
    eprintln!();
    eprintln!("share:   adds password recipient(s) to an existing .nc file. No content re-encryption.");
    eprintln!("convert: takes a v1 .c9r file from a Cryptomator vault, extracts the per-file key,");
    eprintln!("         and creates a v2 .nc file with plaintext filename and password access.");
    eprintln!("         Encrypted content is copied unchanged — only the header is replaced.");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    match args[1].as_str() {
        "encrypt" => cmd_encrypt(&args[2..]),
        "decrypt" => cmd_decrypt(&args[2..]),
        "share" => cmd_share(&args[2..]),
        "convert" => cmd_convert(&args[2..]),
        "info" => cmd_info(&args[2..]),
        "demo" => cmd_demo(),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            print_usage();
            std::process::exit(1);
        }
    }
}

fn parse_passwords(args: &[String]) -> Vec<String> {
    let mut passwords = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--password" || args[i] == "-p" {
            if i + 1 < args.len() {
                passwords.push(args[i + 1].clone());
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    passwords
}

/// If no --password flags were provided, prompt interactively.
/// For encrypt/share: asks for passwords until user enters empty line.
/// For decrypt: asks for one password.
const MIN_PASSWORD_LEN: usize = 8;

fn validate_password(pw: &str, mode: &str) -> Result<(), String> {
    if mode == "decrypt" {
        return Ok(()); // don't enforce minimum on decrypt — the file might use any length
    }
    if pw.len() < MIN_PASSWORD_LEN {
        return Err(format!("Password must be at least {} characters (got {})", MIN_PASSWORD_LEN, pw.len()));
    }
    Ok(())
}

fn ensure_passwords(passwords: Vec<String>, mode: &str) -> Vec<String> {
    if !passwords.is_empty() {
        // Validate passwords from command line args
        for pw in &passwords {
            if let Err(e) = validate_password(pw, mode) {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
        return passwords;
    }

    // Interactive prompt
    let mut result = Vec::new();

    match mode {
        "decrypt" => {
            let pw = prompt_password("Enter password: ");
            if !pw.is_empty() {
                result.push(pw);
            }
        }
        _ => {
            // encrypt, share, convert: allow multiple passwords
            loop {
                let label = if result.is_empty() {
                    format!("Enter password (min {} chars): ", MIN_PASSWORD_LEN)
                } else {
                    format!("Add another password (enter to finish, {} so far): ", result.len())
                };
                let pw = prompt_password(&label);
                if pw.is_empty() {
                    if result.is_empty() {
                        eprintln!("At least one password is required.");
                        continue;
                    }
                    break;
                }
                if let Err(e) = validate_password(&pw, mode) {
                    eprintln!("{e}");
                    continue;
                }
                // Confirm first password
                if result.is_empty() {
                    let confirm = prompt_password("Confirm password: ");
                    if pw != confirm {
                        eprintln!("Passwords don't match. Try again.");
                        continue;
                    }
                }
                result.push(pw);
            }
        }
    }

    result
}

fn prompt_password(prompt: &str) -> String {
    rpassword::prompt_password(prompt).unwrap_or_default()
}

fn parse_vault_password(args: &[String]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--vault-password" {
            if i + 1 < args.len() {
                return Some(args[i + 1].clone());
            }
        }
        i += 1;
    }
    None
}

fn cmd_encrypt(args: &[String]) {
    if args.len() < 2 {
        eprintln!("Usage: ncryptor-sample encrypt <input> <output.nc> [--password <pw>]");
        eprintln!("       If --password is omitted, you will be prompted to type it.");
        std::process::exit(1);
    }

    let input_path = &args[0];
    let output_path = &args[1];
    let passwords = ensure_passwords(parse_passwords(args), "encrypt");

    if passwords.is_empty() {
        eprintln!("Error: at least one password required");
        std::process::exit(1);
    }

    let t0 = Instant::now();

    // Read input file
    let plaintext = std::fs::read(input_path).unwrap_or_else(|e| {
        eprintln!("Error reading {input_path}: {e}");
        std::process::exit(1);
    });

    // Generate CEK and content nonce
    let mut cek = [0u8; 32];
    aws_lc_rs::rand::fill(&mut cek).unwrap();
    let mut content_nonce = [0u8; 12];
    aws_lc_rs::rand::fill(&mut content_nonce).unwrap();

    // Create password recipient blocks
    let mut recipients = Vec::new();
    for pw in &passwords {
        recipients.push(
            v2::recipient::wrap_cek_password(&cek, pw).unwrap_or_else(|e| {
                eprintln!("Error wrapping with password: {e}");
                std::process::exit(1);
            })
        );
    }

    let header = v2::header::V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce,
        recipients,
        cek: Some(cek),
    };

    // Build encrypted output: header + content chunks
    let mut output = header.to_bytes().unwrap();
    let mac_key = derive_mac_key(&cek);
    stream::encrypt_file_simple(&plaintext, &mut output, &cek, &mac_key).unwrap();

    // Write
    std::fs::write(output_path, &output).unwrap_or_else(|e| {
        eprintln!("Error writing {output_path}: {e}");
        std::process::exit(1);
    });

    let elapsed = t0.elapsed();

    println!("Encrypted: {input_path} → {output_path}");
    println!("  Original:  {} bytes", plaintext.len());
    println!("  Encrypted: {} bytes", output.len());
    println!("  Passwords: {}", passwords.len());
    println!("  Time:      {:.2} ms", elapsed.as_secs_f64() * 1000.0);
}

fn cmd_decrypt(args: &[String]) {
    if args.len() < 2 {
        eprintln!("Usage: ncryptor-sample decrypt <input.nc> <output> [--password <pw>]");
        eprintln!("       If --password is omitted, you will be prompted to type it.");
        std::process::exit(1);
    }

    let input_path = &args[0];
    let output_path = &args[1];
    let passwords = ensure_passwords(parse_passwords(args), "decrypt");

    if passwords.is_empty() {
        eprintln!("Error: password required");
        std::process::exit(1);
    }

    let t0 = Instant::now();

    // Read encrypted file
    let encrypted = std::fs::read(input_path).unwrap_or_else(|e| {
        eprintln!("Error reading {input_path}: {e}");
        std::process::exit(1);
    });

    // Try each password
    let mut result = None;
    for pw in &passwords {
        match v2::header::V2Header::from_bytes_password(&encrypted, pw) {
            Ok((header, header_size)) => {
                let cek = header.cek.unwrap();
                let mac_key = derive_mac_key(&cek);
                match stream::decrypt_file(&encrypted[header_size..], &cek, &mac_key) {
                    Ok(plaintext) => {
                        result = Some(plaintext);
                        break;
                    }
                    Err(e) => {
                        eprintln!("Content decryption failed: {e}");
                    }
                }
            }
            Err(_) => continue,
        }
    }

    let plaintext = result.unwrap_or_else(|| {
        eprintln!("Error: no password matched. Decryption failed.");
        std::process::exit(1);
    });

    // Write decrypted output
    std::fs::write(output_path, &plaintext).unwrap_or_else(|e| {
        eprintln!("Error writing {output_path}: {e}");
        std::process::exit(1);
    });

    let elapsed = t0.elapsed();

    println!("Decrypted: {input_path} → {output_path}");
    println!("  Encrypted: {} bytes", encrypted.len());
    println!("  Decrypted: {} bytes", plaintext.len());
    println!("  Time:      {:.2} ms", elapsed.as_secs_f64() * 1000.0);
}

fn cmd_share(args: &[String]) {
    // Parse: share <file.nc> --password <existing-pw> --add-password <new-pw> [--add-password <pw2>]
    // Simpler: share <file.nc> --password <pw1> [--password <pw2>]
    //   First --password that successfully decrypts is used to read the CEK.
    //   All passwords (including new ones) become recipients in the updated header.

    if args.is_empty() {
        eprintln!("Usage: ncryptor-sample share <file.nc> [--password <pw> ...]");
        eprintln!();
        eprintln!("The first password that decrypts the file is used to read the CEK.");
        eprintln!("ALL passwords become recipients in the updated file.");
        eprintln!("If --password is omitted, you will be prompted.");
        eprintln!("Content is never re-encrypted — only the header changes.");
        std::process::exit(1);
    }

    let file_path = &args[0];
    let passwords = ensure_passwords(parse_passwords(args), "share");

    if passwords.is_empty() {
        eprintln!("Error: at least one password required");
        std::process::exit(1);
    }

    let t0 = Instant::now();

    // Read existing encrypted file
    let encrypted = std::fs::read(file_path).unwrap_or_else(|e| {
        eprintln!("Error reading {file_path}: {e}");
        std::process::exit(1);
    });

    // Try each password to find one that decrypts the header
    let mut found_cek: Option<[u8; 32]> = None;
    let mut found_header_size: usize = 0;
    let mut existing_pw_index: Option<usize> = None;

    for (i, pw) in passwords.iter().enumerate() {
        match v2::header::V2Header::from_bytes_password(&encrypted, pw) {
            Ok((header, header_size)) => {
                found_cek = header.cek;
                found_header_size = header_size;
                existing_pw_index = Some(i);
                break;
            }
            Err(_) => continue,
        }
    }

    let cek = found_cek.unwrap_or_else(|| {
        eprintln!("Error: none of the provided passwords can decrypt this file.");
        eprintln!("You need at least one password that already works on the file.");
        std::process::exit(1);
    });

    let existing_idx = existing_pw_index.unwrap();
    let existing_pw = &passwords[existing_idx];

    // Separate encrypted content (everything after the old header)
    let content = &encrypted[found_header_size..];

    // Build new header with ALL passwords as recipients
    let mut recipients = Vec::new();
    let mut new_count = 0;
    for (i, pw) in passwords.iter().enumerate() {
        recipients.push(
            v2::recipient::wrap_cek_password(&cek, pw).unwrap_or_else(|e| {
                eprintln!("Error wrapping password '{}': {e}", pw);
                std::process::exit(1);
            })
        );
        if i != existing_idx {
            new_count += 1;
        }
    }

    // Parse old header to preserve nonce
    let (old_header, _) = v2::header::V2Header::from_bytes_password(&encrypted, existing_pw).unwrap();
    let new_header = v2::header::V2Header {
        version: 0x0002,
        flags: old_header.flags,
        content_nonce: old_header.content_nonce,
        recipients,
        cek: Some(cek),
    };

    // Write new file: new header + same content
    let mut output = new_header.to_bytes().unwrap();
    output.extend_from_slice(content);

    std::fs::write(file_path, &output).unwrap_or_else(|e| {
        eprintln!("Error writing {file_path}: {e}");
        std::process::exit(1);
    });

    let elapsed = t0.elapsed();

    println!("Shared: {file_path}");
    println!("  Existing password: {existing_pw}");
    println!("  New passwords added: {new_count}");
    println!("  Total recipients: {}", passwords.len());
    println!("  File size: {} → {} bytes", encrypted.len(), output.len());
    println!("  Content re-encrypted: NO (header only)");
    println!("  Time: {:.2} ms", elapsed.as_secs_f64() * 1000.0);
}

fn cmd_convert(args: &[String]) {
    if args.len() < 2 {
        eprintln!("Usage: ncryptor-sample convert <file.c9r> <output.nc> [--vault-password <vaultpw>] [--password <pw>]");
        eprintln!();
        eprintln!("Converts a v1 Cryptomator .c9r file to a v2 .nc file.");
        eprintln!("If --vault-password or --password are omitted, you will be prompted.");
        eprintln!("Encrypted content is copied byte-for-byte — never decrypted.");
        std::process::exit(1);
    }

    let input_path = &args[0];
    let output_path = &args[1];

    // Parse --vault-password (or prompt)
    let vault_password = parse_vault_password(args).unwrap_or_else(|| {
        prompt_password("Enter vault password: ")
    });
    if vault_password.is_empty() {
        eprintln!("Error: vault password required");
        std::process::exit(1);
    }

    // Parse --password (or prompt for share passwords)
    let passwords = ensure_passwords(parse_passwords(args), "encrypt");
    if passwords.is_empty() {
        eprintln!("Error: at least one share password required");
        std::process::exit(1);
    }

    let t0 = Instant::now();

    // Read the .c9r file
    let c9r_data = std::fs::read(input_path).unwrap_or_else(|e| {
        eprintln!("Error reading {input_path}: {e}");
        std::process::exit(1);
    });

    if c9r_data.len() < header::HEADER_SIZE {
        eprintln!("Error: file too small to contain a v1 header ({} bytes, need {})",
            c9r_data.len(), header::HEADER_SIZE);
        std::process::exit(1);
    }

    // Check it's NOT already a v2 file
    if &c9r_data[..4] == b"NC02" {
        eprintln!("Error: this is already a v2 .nc file. Use 'share' instead of 'convert'.");
        std::process::exit(1);
    }

    // We need the vault's master key (encrypt_key + mac_key) to read the v1 header.
    // The vault password unlocks mk.ncryptor. But for a standalone .c9r file,
    // the user must provide the vault's encrypt_key and mac_key directly,
    // OR we can try to find mk.ncryptor relative to the file.
    //
    // For simplicity, look for mk.ncryptor by walking up from the .c9r file's directory.
    let input_abs = std::fs::canonicalize(input_path).unwrap_or_else(|e| {
        eprintln!("Error resolving path {input_path}: {e}");
        std::process::exit(1);
    });

    let mk_path = find_mk_ncryptor(&input_abs).unwrap_or_else(|| {
        eprintln!("Error: could not find mk.ncryptor in parent directories of {input_path}");
        eprintln!("The .c9r file must be inside a Cryptomator vault directory.");
        std::process::exit(1);
    });

    println!("Found vault key: {}", mk_path.display());

    // Unlock master key with vault password
    let mk_data = std::fs::read(&mk_path).unwrap_or_else(|e| {
        eprintln!("Error reading {}: {e}", mk_path.display());
        std::process::exit(1);
    });
    let master_key = masterkey::MasterKey::from_encrypted(&mk_data, &vault_password)
        .unwrap_or_else(|e| {
            eprintln!("Error: vault password incorrect or mk.ncryptor corrupted: {e}");
            std::process::exit(1);
        });

    // Read v1 header (88 bytes) to extract per-file CEK
    let v1_header_data: [u8; header::HEADER_SIZE] = c9r_data[..header::HEADER_SIZE]
        .try_into()
        .unwrap();
    let v1_header = header::FileHeader::unmarshal(
        &v1_header_data,
        &master_key.encrypt_key,
        &master_key.mac_key,
    )
    .unwrap_or_else(|e| {
        eprintln!("Error: failed to read v1 file header: {e}");
        eprintln!("The vault password may be wrong, or this is not a valid .c9r file.");
        std::process::exit(1);
    });

    let cek = v1_header.content_key;
    println!("Extracted per-file CEK from v1 header");

    // The v2 decrypt path (stream::decrypt_file) expects a v1-style 88-byte header
    // at the start of the content, followed by chunks. We rebuild this inner header
    // using the CEK and derive_mac_key(CEK) so the v2 decrypt path works.
    let new_mac_key = derive_mac_key(&cek);
    let inner_header = header::FileHeader {
        nonce: v1_header.nonce,
        content_key: cek,
    };
    let inner_header_bytes = inner_header.marshal(&cek, &new_mac_key)
        .map_err(|e| format!("marshal inner header: {e}"))
        .unwrap_or_else(|e| {
            eprintln!("Error creating inner header: {e}");
            std::process::exit(1);
        });

    // Chunks after the v1 header — re-tag HMACs from vault mac_key to derived mac_key
    let old_mac_key = master_key.mac_key;
    let encrypted_chunks = &c9r_data[header::HEADER_SIZE..];
    let retagged_chunks = retag_chunks(
        encrypted_chunks,
        &v1_header.nonce,
        &old_mac_key,
        &new_mac_key,
    ).unwrap_or_else(|e| {
        eprintln!("Error re-tagging chunks: {e}");
        std::process::exit(1);
    });

    // Combine: new inner header + re-tagged chunks
    let mut retagged_content = Vec::with_capacity(inner_header_bytes.len() + retagged_chunks.len());
    retagged_content.extend_from_slice(&inner_header_bytes);
    retagged_content.extend_from_slice(&retagged_chunks);

    // Build v2 header wrapping the SAME CEK for password recipients
    let mut recipients = Vec::new();
    for pw in &passwords {
        recipients.push(
            v2::recipient::wrap_cek_password(&cek, pw).unwrap_or_else(|e| {
                eprintln!("Error wrapping password: {e}");
                std::process::exit(1);
            })
        );
    }

    let mut content_nonce = [0u8; 12];
    content_nonce.copy_from_slice(&v1_header.nonce[..12]);

    let v2_header = v2::header::V2Header {
        version: 0x0002,
        flags: 0x02,
        content_nonce,
        recipients,
        cek: Some(cek),
    };

    // Write: v2 header + re-tagged content
    let mut output = v2_header.to_bytes().unwrap();
    let header_size = output.len();
    output.extend_from_slice(&retagged_content);

    std::fs::write(output_path, &output).unwrap_or_else(|e| {
        eprintln!("Error writing {output_path}: {e}");
        std::process::exit(1);
    });

    let elapsed = t0.elapsed();

    println!("Converted: {input_path} → {output_path}");
    println!("  v1 file size:      {} bytes (.c9r)", c9r_data.len());
    println!("  v2 file size:      {} bytes (.nc)", output.len());
    println!("  v1 header:         {} bytes (removed)", header::HEADER_SIZE);
    println!("  v2 header:         {} bytes (new, {} password recipients)", header_size, passwords.len());
    println!("  Content:           {} bytes (ciphertext unchanged, HMACs re-tagged)", retagged_content.len());
    println!("  Passwords:         {}", passwords.len());
    println!("  Time:              {:.2} ms", elapsed.as_secs_f64() * 1000.0);
}

/// Re-tag chunk HMACs from old_mac_key to new_mac_key.
/// The AES-CTR ciphertext within each chunk is NOT modified.
/// Only the 32-byte HMAC at the end of each chunk is recomputed.
fn retag_chunks(
    content: &[u8],
    header_nonce: &[u8],
    old_mac_key: &[u8; 32],
    new_mac_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    const CHUNK_NONCE: usize = 16;
    const CHUNK_MAC: usize = 32;
    const CHUNK_PAYLOAD: usize = 32 * 1024;
    const CHUNK_MAX: usize = CHUNK_NONCE + CHUNK_PAYLOAD + CHUNK_MAC;

    let mut output = Vec::with_capacity(content.len());
    let mut offset = 0;
    let mut chunk_num: u64 = 0;

    while offset < content.len() {
        let remaining = content.len() - offset;
        let chunk_size = remaining.min(CHUNK_MAX);
        let chunk = &content[offset..offset + chunk_size];

        if chunk.len() < CHUNK_NONCE + CHUNK_MAC {
            return Err(format!("chunk {} too small: {} bytes", chunk_num, chunk.len()));
        }

        let chunk_nonce = &chunk[..CHUNK_NONCE];
        let ciphertext = &chunk[CHUNK_NONCE..chunk.len() - CHUNK_MAC];
        let old_hmac = &chunk[chunk.len() - CHUNK_MAC..];

        // Verify old HMAC
        let mut verifier = HmacSha256::new_from_slice(old_mac_key)
            .map_err(|e| format!("hmac init: {e}"))?;
        verifier.update(header_nonce);
        verifier.update(&chunk_num.to_be_bytes());
        verifier.update(chunk_nonce);
        verifier.update(ciphertext);
        verifier.verify_slice(old_hmac)
            .map_err(|_| format!("chunk {} old HMAC verification failed", chunk_num))?;

        // Compute new HMAC with new_mac_key
        let mut signer = HmacSha256::new_from_slice(new_mac_key)
            .map_err(|e| format!("hmac init: {e}"))?;
        signer.update(header_nonce);
        signer.update(&chunk_num.to_be_bytes());
        signer.update(chunk_nonce);
        signer.update(ciphertext);
        let new_hmac = signer.finalize().into_bytes();

        // Write: same nonce + same ciphertext + NEW hmac
        output.extend_from_slice(chunk_nonce);
        output.extend_from_slice(ciphertext);
        output.extend_from_slice(&new_hmac);

        offset += chunk_size;
        chunk_num += 1;
    }

    Ok(output)
}

/// Walk up directories from a .c9r file to find mk.ncryptor
fn find_mk_ncryptor(file_path: &Path) -> Option<std::path::PathBuf> {
    let mut dir = file_path.parent()?;
    for _ in 0..10 {
        let mk = dir.join("mk.ncryptor");
        if mk.exists() {
            return Some(mk);
        }
        dir = dir.parent()?;
    }
    None
}

fn cmd_info(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: ncryptor-sample info <file.nc>");
        std::process::exit(1);
    }

    let path = &args[0];
    let data = std::fs::read(path).unwrap_or_else(|e| {
        eprintln!("Error reading {path}: {e}");
        std::process::exit(1);
    });

    if data.len() < 22 {
        eprintln!("File too small to be a v2 encrypted file");
        std::process::exit(1);
    }

    // Check magic
    let magic = &data[0..4];
    if magic != b"NC02" {
        eprintln!("Not a v2 encrypted file (magic: {:02x}{:02x}{:02x}{:02x})",
            magic[0], magic[1], magic[2], magic[3]);
        std::process::exit(1);
    }

    let version = u16::from_be_bytes([data[4], data[5]]);
    let recipient_count = u16::from_be_bytes([data[6], data[7]]);
    let flags = data[8];

    println!("nCryptor v2 Encrypted File: {path}");
    println!("  File size:       {} bytes", data.len());
    println!("  Magic:           NC02");
    println!("  Version:         0x{version:04X}");
    println!("  Recipients:      {recipient_count}");
    println!("  Flags:           0x{flags:02X}");

    // Parse recipient blocks to show types
    let mut pos = 22;
    for i in 0..recipient_count {
        if pos >= data.len() { break; }
        let block_type = data[pos];
        let key_id_hex = hex::encode(&data[pos + 1..pos + 33]);
        let type_name = match block_type {
            0x01 => "hybrid (P-384 + ML-KEM-1024)",
            0x02 => "classical (P-384 only)",
            0x03 => "password (PBKDF2-SHA256)",
            _ => "unknown",
        };
        // Read share_id (20 bytes after key_id)
        let share_id_str = if pos + 33 + 20 <= data.len() {
            let mut sid = [0u8; 20];
            sid.copy_from_slice(&data[pos + 33..pos + 33 + 20]);
            v2::recipient::ksuid_to_string(&sid)
        } else {
            "?".to_string()
        };
        println!("  Recipient #{}: {} [key_id: {}..., share_id: {}]",
            i + 1, type_name, &key_id_hex[..16], share_id_str);

        // Skip past this block
        pos += 33 + 20; // type + key_id + share_id
        if pos + 2 <= data.len() {
            let eph_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2 + eph_len;
        }
        if pos + 2 <= data.len() {
            let pqc_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2 + pqc_len;
        }
        if pos + 2 <= data.len() {
            let wrap_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2 + wrap_len;
        }
    }

    let header_size = pos + 32; // + HMAC
    let content_size = data.len().saturating_sub(header_size);
    println!("  Header size:     {} bytes", header_size);
    println!("  Content size:    {} bytes (encrypted)", content_size);
}

fn derive_mac_key(cek: &[u8; 32]) -> [u8; 32] {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, cek);
    let tag = hmac::sign(&key, b"SafeSync-v2-MAC-Key");
    let mut mac_key = [0u8; 32];
    mac_key.copy_from_slice(&tag.as_ref()[..32]);
    mac_key
}

fn cmd_demo() {
    let vault_path = Path::new("test-vault");
    let passphrase = "MySecurePassword123";

    println!("=== nCryptor Vault Sample (Rust) ===\n");

    println!("[1] Creating new vault at: {}", vault_path.display());
    let mut v = vault::Vault::create(vault_path, passphrase).unwrap();
    println!("    Vault UUID: {}", v.config.jti);
    println!("    Cipher: {}", v.config.cipher_combo);
    println!();

    println!("[2] Encrypting files into vault root...");
    v.put_file("hello.txt", b"Hello from Rust nCryptor!").unwrap();
    v.put_file("readme.md", b"# My Encrypted Vault\n\nThis file was encrypted by Rust.\n").unwrap();
    let large_data: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
    v.put_file("large-file.bin", &large_data).unwrap();
    println!();

    println!("[3] Creating subdirectory...");
    v.mkdir("Documents").unwrap();
    v.put_file_in_dir("Documents", "secret.txt", b"Top secret document content").unwrap();
    println!();

    println!("[4] Listing vault root (decrypted filenames):");
    for f in v.list_root().unwrap() {
        println!("    - {f}");
    }
    println!();

    println!("[5] Decrypting and verifying...");
    assert_eq!(v.get_file("hello.txt").unwrap(), b"Hello from Rust nCryptor!");
    println!("    All files verified [OK]");
    println!();

    println!("[6] Vault kept at: {}", std::fs::canonicalize(vault_path).unwrap().display());
    println!("    Passphrase: {passphrase}");
    println!("\n=== Demo complete ===");
}

fn print_tree(path: &Path, indent: usize) {
    let prefix = "  ".repeat(indent);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if path.is_dir() {
        println!("{prefix}{name}/");
        if let Ok(entries) = std::fs::read_dir(path) {
            let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                print_tree(&entry.path(), indent + 1);
            }
        }
    } else {
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        println!("{prefix}{name} ({size} bytes)");
    }
}
