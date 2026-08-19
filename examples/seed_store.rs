//! Seeds a vault entry through the engine's registry, so the macOS UI side
//! can be pointed at the same file to prove they interoperate.
use ncryptor_sample::safeconsole::vault_registry as reg;

fn main() {
    let path = "/tmp/SafeCryptInteropVault";
    let _ = std::fs::create_dir_all(path);
    reg::upsert(path, Some("Interop Vault"), Some("/Volumes/Interop"),
                Some("https://kitten.safeconsolecloud.io/connect/abc"), Some("dev-interop"), None);
    reg::set_mounted(path, true, Some("cli"));
    reg::save_server_details(path, "node-7", "6.7.0", "Acme Corp", "Enterprise");
    println!("seeded serial={}", reg::serial_for(path).unwrap_or_default());
}
