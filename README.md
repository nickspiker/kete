<p align="center">
  <img src="kete.png" alt="kete" width="400"/>
</p>

# kete

**Encrypted keyed storage — a woven basket: put anything in, lock it with any key, carry it anywhere.**

*kete* (te reo Māori): a woven basket — the opaque bag you put things into.

`kete` is a small keyed store: `put` / `get` / `delete` values by string key, optionally encrypted per-key with XChaCha20-Poly1305, stored durably and crash-proof in a [manifestus](https://crates.io/crates/manifestus) dual-ring vault. It's a tool, not a policy — you decide what goes in, where it lives, and what key locks it.

You hand it three things: an `app` namespace, a 32-byte vault seed (the name: `tohu::handle_seed` of a handle, or any 32 bytes of yours), and a 32-byte `secret`. The vault's filename and every per-key encryption key derive from those. **The interesting one is the secret, and choosing it is the whole point** — it's what binds (or doesn't bind) the vault to a machine, a password, or an identity. kete just does the derivation, encryption, and durable storage; the security posture is whatever your secret is.

## The secret is the lever

Same vault, one parameter, three postures:

- **Machine-bound.** Pass [`tohu`](https://crates.io/crates/tohu)'s `device_secret()` (a machine fingerprint) and the vault only opens on this machine — a copied or backed-up file won't decrypt elsewhere.
- **Portable.** Pass a passphrase-derived key, or a recoverable identity key, and the same vault opens on any machine that has the secret. Move it, sync it, restore it on new hardware; confidentiality rests on the secret, not the hardware.
- **Plaintext.** `new_plaintext` skips encryption entirely (the secret then only scopes the path) — durable and integrity-checked but readable on disk, e.g. `vsfinfo` on a VSF value. For data that isn't secret.

kete is agnostic: it derives a per-key key from `(key, vault seed, secret)` and gets out of the way.

## What it gives you

- **Per-key encryption (optional, on by default).** Each logical key gets its own XChaCha20-Poly1305 key via BLAKE3 over the key's address + the vault seed + your secret. Distinct key per entry; the secret you supply decides portability.
- **Durable + crash-proof.** Values land in a manifestus vault: mirrored 4KB block devices, a generation ring, write-verify-then-mirror. Power loss at any byte boundary is normal operation, not a corruption event. Every block is BLAKE3-sealed, so integrity holds even in plaintext mode.
- **Opaque addressing.** A logical key is hashed to a 32-byte vault address. The directory holds opaque names; the filesystem leaks nothing about contents.
- **Point-lookup only.** `get` / `put` / `delete`, no iteration over keys — the model of the vault underneath. `live_addrs` lists the vault's opaque 32-byte addresses, never a logical key. Layer your own index on top if you need to scan.

## Usage

```rust
use kete::{App, FlatStorage};

// `id` namespaces the vault filename + KDF contexts; `dir` is the on-disk subdirectory.
const APP: App = App { id: "myapp", dir: "MyApp" };

// The secret is yours to choose. This one binds the vault to this machine; swap it
// for a passphrase-derived or identity key to make the vault portable.
let secret = tohu::device::device_secret()?;
let store = FlatStorage::new(APP, tohu::handle_seed("alice"), secret)?;

store.write("contacts/index", b"...bytes (VSF or anything)...")?;
let got = store.read("contacts/index")?;   // Option<Vec<u8>>
store.delete("contacts/index")?;

if store.degraded() {
    // a mirror was missing/diverged at open, or died mid-session — surface it
}
```

`new_plaintext` is the unencrypted variant. The raw `encrypt_bytes` / `decrypt_bytes` helpers (XChaCha20-Poly1305, `[24-byte nonce ‖ ciphertext+tag]`) are exposed for the same wire format outside the vault.

**One engine per vault file.** Two `new()` engines on the same file are two in-RAM states racing the same mirrors. A vault reachable from more than one call site opens with `FlatStorage::open_shared(app, vault_seed, secret)`, which returns the one process-wide `Arc<FlatStorage>` for that file. Across processes the ring file's lock refuses a second engine (manifestus `Error::Busy`).

### The device vault

`FlatStorage::open_device_shared(app, device_secret)` opens the one device vault, named from the device secret alone, so it exists from first launch before any identity does. The `*_device` methods (`write_device`, `read_device`, `delete_device`, the `_batch` and `_bulk` forms) work at once; identity-scope entries (`write`, `read`, the `_addr` forms) open once `set_identity(identity_seed)` is called at attest. `device_vault_present` asks whether one is on disk without opening it; `retire` then `discard_device_vault` is a wipe that keeps the process alive; `rehome_into` carries every live entry into a vault under another secret at the same addresses.

### Addresses and batches

A caller that already holds a 32-byte address uses `write_addr` / `read_addr` / `delete_addr` with no string in between (`entry_addr` gives the address a string key maps to). `read_addr_batch` reads many addresses in one call, one answer each in order. `apply_addr_batch` applies puts and deletes in order as one batch, usually one commit.

### Domain keys

`derive_domain_key(domain, root, salt)` is the one derivation every holder shares for a domain's key under one identity on one device. After `set_domain_key` every identity-scope write seals under it and reads try it first, falling back to the v0 key; `convert_to_domain_keys` re-seals every value in place and reports the counts (`Converted`). `set_prior_domain_key` names a key the vault sealed under before the current one.

### keteinfo

The `keteinfo` binary is the decrypting companion to manifestus's `vaultinfo`: given the app, seed and secret it derives addresses, decrypts, and prints a value that parses as VSF thru the VSF inspector. It always works on copies of the ring files, never the live ones.

### ferros

On `target_os = "ferros"` there are no files: the same `FlatStorage` keeps every entry in the kernel's vault scope by the 32-byte address kete already derives, and the manifestus-over-files path and the path functions are not compiled.

## Security model

Your security posture is your secret's posture — kete imposes none of its own. A machine-bound secret makes a leaked or backed-up vault file useless on another machine; a portable secret makes it as safe as that secret is kept; plaintext mode has integrity but no confidentiality. In every case manifestus guarantees integrity (every block BLAKE3-sealed). What no file-based scheme defends on a desktop is same-user malware — a process with your UID has your files and can recompute whatever your code can; that's the Unix model, and the endgame is a hardware-isolated secret.

Built for the passless app stack (photon, idiosync, …), but it's a general tool — use it for whatever you like.

## License

MIT OR Apache-2.0, at your option.
