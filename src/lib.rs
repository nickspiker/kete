//! kete — encrypted keyed storage over a manifestus vault.
//!
//! *kete* (te reo Māori): a woven basket — the opaque bag you put things into.
//!
//! The shared storage adapter for the passless app stack. Each app opens a dual-ring manifestus vault and reads/writes values by logical string key; kete optionally encrypts each value with a per-key XChaCha20-Poly1305 key and addresses it by a per-key derived 32-byte handle. Callers (photon's `contacts.rs`, idiosync's archive, ...) only ever see logical keys and plaintext. The vault is scoped by a 32-byte `secret`: pass `tohu::device::device_secret()` to bind it to this machine, or a portable secret to make a vault that travels.
//!
//! Extracted from photon's `src/storage/{flat,mod}.rs`. The only behavioural change is parameterization: `App { id, dir }` replaces photon's baked-in `"photon"` / `"Photon"` constants. With `App { id: "photon", dir: "Photon" }` the KDF contexts (`photon.storage.encryption.v0` / `.entry.v0`) and the `tohu::vault_path_name("photon", …)` filename are reproduced exactly, so existing photon vaults remain readable.
//!
//! Crash model (inherited from manifestus): power loss at ANY byte boundary is normal operation. Every block self-validates; the committed generation defines exactly which writes exist; the rollback fence keeps the last 4 generations restorable. Open replicates divergent mirrors block-level (verified, never a file copy) before composing them.

#[cfg(not(target_os = "ferros"))]
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
#[cfg(not(target_os = "ferros"))]
use manifestus::{FileDev, Mirror, Vault, HOST_RING_LOG2};

/// The most blocks of a host vault's tree its engine keeps in memory: 64 MiB, which holds the whole tree of a vault of gigabytes (photon's 2 GiB vault, 2026-12-27: about 12,800 blocks), so a get after the walk reads no index block from the media.
/// It fills as blocks are read and never before, so a small vault keeps a small cache.
#[cfg(not(target_os = "ferros"))]
const HOST_CACHE_BLOCKS: usize = 1 << 14;

use rand::RngCore;

#[cfg(target_os = "ferros")]
mod ferros;

/// Shadow-ring filename suffix used when XDG config_dir == data_dir (macOS): both rings live in the same directory but with distinct names, keeping the dual-ring invariant intact across platforms.
#[cfg(not(target_os = "ferros"))]
const VAULT_SHADOW_SUFFIX: &str = ".shadow";

/// Initial tract size: 4096 blocks = 16MB per mirror file. Deliberately small — a vault starts small and growth is one fallocate + commit.
#[cfg(not(target_os = "ferros"))]
const INITIAL_TRACT_BLOCKS: u64 = 4096;

/// Identifies the calling application. `id` feeds the `tohu::vault_path_name` filename and the per-key KDF context strings; `dir` is the XDG subdirectory the dual rings live under. Both are stable per app — changing either orphans that app's existing vaults.
#[derive(Clone, Copy)]
pub struct App<'a> {
    pub id: &'a str,
    pub dir: &'a str,
}

// ============================================================================ Error ======================================================================

#[derive(Debug)]
pub enum StorageError {
    Io(std::io::Error),
    Crypto(String),
    Parse(String),
    /// Vault-layer error from the manifestus backend.
    Vault(String),
}

impl From<std::io::Error> for StorageError {
    fn from(e: std::io::Error) -> Self {
        StorageError::Io(e)
    }
}

impl From<String> for StorageError {
    fn from(s: String) -> Self {
        StorageError::Vault(s)
    }
}

impl From<manifestus::Error> for StorageError {
    fn from(e: manifestus::Error) -> Self {
        StorageError::Vault(e.to_string())
    }
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageError::Io(e) => write!(f, "IO: {}", e),
            StorageError::Crypto(s) => write!(f, "Crypto: {}", s),
            StorageError::Parse(s) => write!(f, "Parse: {}", s),
            StorageError::Vault(s) => write!(f, "Vault: {}", s),
        }
    }
}

impl std::error::Error for StorageError {}

// ============================================================================ Shared encryption ==========================================================

/// Encrypt with XChaCha20-Poly1305 + a fresh 24-byte random nonce. Output layout is `[nonce: 24B] || [ciphertext + 16B auth tag]`. One call site for the whole stack so a future change (algorithm bump, AAD scheme) lands in one place.
///
/// The 192-bit nonce (2026-08-18 migration from ChaCha20-Poly1305's 96-bit) removes the birthday bound on random nonces entirely: a fleet may seal unbounded values under one key with no collision concern. [`decrypt_bytes`] no longer reads the legacy 12-byte-nonce format (its reader was dropped 2026-10-17).
pub fn encrypt_bytes(plaintext: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher.encrypt(&nonce, plaintext).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(24 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// The logical-string entry address, exposed for inspection tooling beside [`derive_addr_key`].
pub fn derive_entry_addr(app_id: &str, key: &str) -> [u8; 32] {
    blake3::derive_key(&format!("{}.storage.entry.v0", app_id), key.as_bytes())
}

/// A domain-scoped entry address (photon's `vault_key` shape): same context, input = domain bytes ‖ 32-byte scope.
pub fn derive_scoped_addr(app_id: &str, domain: &str, scope: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(domain.len() + 32);
    input.extend_from_slice(domain.as_bytes());
    input.extend_from_slice(scope);
    blake3::derive_key(&format!("{}.storage.entry.v0", app_id), &input)
}

/// The per-address AEAD key derivation, exposed for inspection tooling (keteinfo, photon-settings-inspect) that opens COPIED ring files outside a FlatStorage — the one derivation, never duplicated.
pub fn derive_addr_key(app_id: &str, addr: &[u8; 32], vault_seed: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    let context = [addr.as_slice(), vault_seed.as_slice(), secret.as_slice()].concat();
    blake3::derive_key(&format!("{}.storage.encryption.v0", app_id), &context)
}

/// The DOMAIN KEY of one domain under one identity on one device (photon docs/global-vault.md "Per-domain separation", owner 2026-12-01): the one derivation every holder shares, so a key the identity holder mints (ferros's identity service, the tohu session) and a key an app derives itself are byte-identical.
/// `domain` is the domain's tag (an app id for an app's own domain), `root` the identity's key root (the memory-hard stretch of the identity seed, CSTV-02), `salt` the device's vault salt (chip-held where a chip exists, the vault's device scope otherwise; destroying it is the shred).
pub fn derive_domain_key(domain: &str, root: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let context = [root.as_slice(), salt.as_slice()].concat();
    blake3::derive_key(&format!("{}.storage.domain.v1", domain), &context)
}

/// The per-address AEAD key under a domain key, the v1 value key: the domain key is opaque here, so a caller handed it by the identity holder and one that derived it are the same caller.
pub fn derive_domain_addr_key(app_id: &str, domain_key: &[u8; 32], addr: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    let context = [domain_key.as_slice(), addr.as_slice(), secret.as_slice()].concat();
    blake3::derive_key(&format!("{}.storage.encryption.v1", app_id), &context)
}

/// Decrypt a blob produced by [`encrypt_bytes`]: XChaCha20-Poly1305, [nonce:24][ct+tag]. The pre-2026-08-18 12-byte-nonce ChaCha reader was dropped 2026-10-17 (Nick: "Ditch the old!") - a value still in that form fails like any undecryptable entry, and the fleet copy replaces it.
pub fn decrypt_bytes(blob: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    // WHY/PROOF: the blob is read back from the vault file and may be any length — under 24 bytes split_at would panic, and under 40 there is no room for a nonce and a tag.
    if blob.len() < 24 + 16 {
        return Err(format!("ciphertext too short: {} bytes (need ≥ 40 for a nonce + tag)", blob.len()));
    }
    let (nonce_bytes, ciphertext) = blob.split_at(24);
    let nonce = XNonce::try_from(nonce_bytes).expect("split_at(24) gives exactly a 24-byte nonce");
    XChaCha20Poly1305::new(key.into())
        .decrypt(&nonce, ciphertext)
        .map_err(|_| "decrypt failed (XChaCha20-Poly1305)".to_string())
}

// ============================================================================ The librarian ==============================================================

/// One message to the librarian — the vault-owner thread. Every op carries its own reply channel; mutations reply after the write is durable, so the sync wrappers below preserve durable-on-return exactly.
enum VaultOp {
    /// The edge an app that held the walk ([`hold_walks`]) lets it go: its opening reads are done.
    Walk,
    Get {
        addr: [u8; 32],
        reply: std::sync::mpsc::Sender<Result<Option<Vec<u8>>, String>>,
    },
    /// Many reads in one message ([`FlatStorage::read_addr_batch`]): the stored bytes at each address, in the order asked, or the first error a Get of them would have given.
    /// One trip through the mailbox instead of one per address, and on the host one pass over the index with nothing set up again between keys.
    GetMany {
        addrs: Vec<[u8; 32]>,
        reply: std::sync::mpsc::Sender<Result<Vec<Option<Vec<u8>>>, String>>,
    },
    Put {
        addr: [u8; 32],
        stored: Vec<u8>,
        reply: std::sync::mpsc::Sender<Result<(), String>>,
    },
    Delete {
        addr: [u8; 32],
        reply: std::sync::mpsc::Sender<Result<(), String>>,
    },
    /// Many put-or-delete ops from ONE caller, applied in order under (usually) one manifestus commit — the transaction shape rārangi's transact posts so its apply phase stops paying one commit per write. `Some(stored)` = put (already encrypted by the caller), `None` = delete.
    Batch {
        items: Vec<([u8; 32], Option<Vec<u8>>)>,
        reply: std::sync::mpsc::Sender<Result<(), String>>,
    },
    Degraded {
        reply: std::sync::mpsc::Sender<bool>,
    },
    /// Re-seal one value in place, atomic against every other op: the librarian reads the stored bytes as a Get queued here would, hands them to `f`, and puts what comes back (`None` leaves the value as it is). The domain-key conversion's op ([`FlatStorage::convert_to_domain_keys`]): a write racing it never lands under bytes the conversion read earlier.
    Transform {
        addr: [u8; 32],
        f: Box<dyn FnOnce(Option<Vec<u8>>) -> Option<Vec<u8>> + Send>,
        reply: std::sync::mpsc::Sender<Result<(), String>>,
    },
    /// Every live entry address — the migration enumeration (see [`FlatStorage::live_addrs`]).
    Keys {
        reply: std::sync::mpsc::Sender<Result<Vec<[u8; 32]>, String>>,
    },
    /// The engine's physique (generation, tract occupancy, live set) — display-grade, answered from RAM.
    Stats {
        reply: std::sync::mpsc::Sender<manifestus::VaultStats>,
    },
}

/// What [`FlatStorage::convert_to_domain_keys`] did: values re-sealed under the domain key, values already under it, device-scope values left alone, values no key opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Converted {
    pub resealed: usize,
    pub already: usize,
    pub device: usize,
    pub unopened: usize,
}

/// What the librarian needs to reopen its vault with the pruning repair open, when a lazy open's walk refuses (see [`FlatStorage::open`]).
#[cfg(not(target_os = "ferros"))]
struct Reopen {
    paths: [PathBuf; 2],
    blocks: u64,
    lost: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(not(target_os = "ferros"))]
impl Reopen {
    /// The repair open over the same files, its losses named in the log and counted.
    fn repair(&self, refusal: &manifestus::Error) -> Result<Vault<FileDev, FileDev>, StorageError> {
        log::warn!("kete: vault open refused ({refusal}) — retrying with the pruning repair open");
        let a = FileDev::create(&self.paths[0], self.blocks)?;
        let b = FileDev::create(&self.paths[1], self.blocks)?;
        let (v, report) = Vault::open_repairing(Mirror::new(a, b).with_events(Box::new(LogSink)).with_cache_blocks(HOST_CACHE_BLOCKS), HOST_RING_LOG2, eagle_now(), manifestus::DeletePolicy::UnlinkOnly)?;
        self.lost.fetch_add(report.dangling.len(), std::sync::atomic::Ordering::Relaxed);
        log::warn!(
            "kete: repair open succeeded — {} stale pointer(s) unlinked, {} dangling pointer(s) pruned (those values are LOST)",
            report.stale.len(),
            report.dangling.len()
        );
        // NAME EVERY LOSS (field 2026-09-03, Leviathan: 43 pruned pointers whose identities were gone forever the moment this log line printed only a count). lba + hash + key + reason is the entire forensic record of what died — without it there is no way to even say WHICH conversations lost rows.
        for d in &report.dangling {
            log::warn!(
                "kete: pruned dangling — lba {} hash {} key {} route {}: {}",
                d.lba,
                hex_prefix(&d.hash),
                d.key.as_ref().map_or("?".to_string(), |k| hex_prefix(k)),
                hex_prefix(&d.route),
                d.reason
            );
        }
        for s in &report.stale {
            log::info!("kete: unlinked stale — lba {} hash {} route {} (fast-deleted, no data behind it)", s.lba, hex_prefix(&s.hash), hex_prefix(&s.route));
        }
        Ok(v)
    }

    /// The lazy open over the same files, as [`FlatStorage::open`] performs it: what the slot is refilled with when a repair open fails, so the engine is never lost.
    fn lazy(&self) -> Result<Vault<FileDev, FileDev>, StorageError> {
        let a = FileDev::create(&self.paths[0], self.blocks)?;
        let b = FileDev::create(&self.paths[1], self.blocks)?;
        Ok(Vault::open_lazy(Mirror::new(a, b).with_events(Box::new(LogSink)).with_cache_blocks(HOST_CACHE_BLOCKS), HOST_RING_LOG2, eagle_now(), manifestus::DeletePolicy::UnlinkOnly)?)
    }

    /// One step of the vault's walk over the librarian's slot; a refusal the repair walk can survive closes the engine and reopens with the repair open in its place. True once settled.
    /// The refusing engine is dropped BEFORE the repair open: its files hold the ring's cross-process lock (manifestus LIB-07), and the repair open takes that same lock, so an engine still alive read as "held by another process" (kete's own torn-block test, 2026-11-03).
    fn step(&self, slot: &mut Option<Vault<FileDev, FileDev>>, most: usize) -> Result<bool, String> {
        let vault = slot.as_mut().expect("the librarian's vault is in its slot");
        match vault.settle_step_of(most) {
            Ok(done) => Ok(done),
            Err(e @ (manifestus::Error::Seal | manifestus::Error::Corrupt(_))) => {
                drop(slot.take());
                match self.repair(&e) {
                    Ok(v) => {
                        *slot = Some(v);
                        Ok(true)
                    }
                    Err(repair_err) => {
                        // The repair refused: the ring is reopened lazily so the engine is not lost, the walk refuses again on the next step, and the error reaches its caller.
                        *slot = Some(self.lazy().map_err(|e| e.to_string())?);
                        Err(repair_err.to_string())
                    }
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// The walk to its end — what a write, an enumeration of the live set's numbers, waits for.
    fn settle(&self, slot: &mut Option<Vault<FileDev, FileDev>>) -> Result<(), String> {
        let t = std::time::Instant::now();
        let was = slot.as_ref().expect("the librarian's vault is in its slot").settled();
        while !self.step(slot, manifestus::hamt::WALK_STEP)? {}
        if !was {
            log::info!("kete: vault walk finished in {} ms, ahead of a write", t.elapsed().as_millis());
        }
        Ok(())
    }
}

/// Whether a vault opened from here on holds its walk until [`FlatStorage::walk`].
static WALKS_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// An app that knows when its opening reads end says so before it opens a vault, and calls [`FlatStorage::walk`] at that edge: until then the walk does not begin, and those reads wait for nothing.
/// Measured beside the short step below (photon, 2026-12-27): a launch's reads took 0.3 s with the walk held, 1.9 s with it stepping short beside them, and five seconds with whole steps.
/// A put that arrives before the edge lands without the walk where the engine allows it (manifestus `Vault::puts_early`); a removal, or a put on a vault whose head does not say its held runs, still finishes the walk first, a step at a time with the reads served between.
/// A walk whose index the host already holds in RAM is not held: its steps cost less than the reads beside them, and it steps while the mailbox is empty ([`librarian`], `fast`).
pub fn hold_walks() {
    WALKS_HELD.store(true, std::sync::atomic::Ordering::Release);
}

/// The walk's short step, in index blocks: what a read arriving mid-step waits for while reads keep coming ([`librarian`]).
/// WHY (2026-12-27, a 2 GiB vault on a SATA SSD): the walk stepped a quarter of a thousand blocks whenever the mailbox was empty, and a launch that reads one value after another leaves it empty between each pair, so every read waited out a whole step: 45 turns of requests cost 147 ms of their own and four seconds of waiting.
#[cfg(not(target_os = "ferros"))]
const WALK_SHORT: usize = 1 << 4;

/// The librarian: the ONE thread that owns the manifestus engine — no mutex exists, so a blocked reader is structurally impossible rather than a per-call-site discipline.
/// The old shape (engine under a Mutex, every thread calling in) meant an innocent read queued behind whichever persist worker held the lock thru a whole encrypted table write — the 2026-08-15 field lag (400-1794ms UI stalls on a per-tick avatar probe).
/// Reads go first: before each mutation the mailbox is drained and every queued Get is answered, so a read waits for at most the ONE write already on the platter, never a queue of them. Writes can theoretically starve under a sustained read flood, but read floods are boot-shaped and brief while writes coalesce upstream — the trade is deliberate.
/// The thread exits when every sender drops (recv errs), dropping the engine; manifestus is crash-safe at any byte boundary, so no explicit flush handshake is needed.
/// After a lazy open the walk that finds what is live runs here a step (a thousand index blocks) at a time whenever the mailbox is empty, so reads never wait for it; a write that arrives first finishes it.
#[cfg(not(target_os = "ferros"))]
fn librarian(vault: Vault<FileDev, FileDev>, rx: std::sync::mpsc::Receiver<VaultOp>, reopen: Reopen) {
    // The engine sits in a slot so the repair reopen (Reopen::step) can close it before opening the ring again; the macro reads it where the walk cannot have emptied it.
    let mut slot: Option<Vault<FileDev, FileDev>> = Some(vault);
    macro_rules! vault {
        () => {
            slot.as_mut().expect("the librarian's vault is in its slot")
        };
    }
    let mut pending: std::collections::VecDeque<VaultOp> = std::collections::VecDeque::new();
    let walk_started = std::time::Instant::now();
    // Whether a request arrived since the walk's last step: while they keep arriving the walk takes short steps ([`WALK_SHORT`]), so each waits a few blocks' reads, and with the mailbox quiet it takes whole ones.
    let mut pressed = false;
    // Whether the walk may step while the mailbox is empty: at once unless the app held it ([`hold_walks`]) to say when its opening reads are done.
    let mut walk_free = !WALKS_HELD.load(std::sync::atomic::Ordering::Acquire);
    // What the walk and the reads beside it cost each other, said once when the walk ends: steps, their time and the longest; turns of the mailbox served meanwhile, their time and the longest.
    let mut walk_cost = (0u32, std::time::Duration::ZERO, std::time::Duration::ZERO);
    let mut served_cost = (0u32, std::time::Duration::ZERO, std::time::Duration::ZERO);
    // What a busy stretch was made of, said when the mailbox next runs dry after a second or more of work: reads, keys read in batches, key listings, commits, reclaim, each a count and its time.
    let mut busy = [(0u64, std::time::Duration::ZERO); 5];
    // The blocks the batches' commits appended since the last line below (the plow's advance across each): what a tract fills by, measured where it is spent.
    let mut appended = 0u64;
    let busy_since = std::cell::Cell::new(std::time::Instant::now());
    // THE WALK KNOWS WHERE ITS INDEX IS (2026-12-27): `fast` says the last step cost under 64 microseconds for each block it asked for, which only an index the host already holds in RAM does (manifestus host.rs, "The warm descriptor": microseconds a block there, a tenth to a third of a millisecond from the media).
    // A fast walk takes whole steps always, steps under a hold while the mailbox is empty, and once free takes its share between turns of requests (`walk_share`, below): a step costs a request less than the request costs itself, and the walk ends a fraction of a second after the open instead of after everything else (a write waits for the walk's end, and Photon's first write of a launch waited seconds for it).
    // A walk reading the media keeps the rules it had: held until the app's edge, short steps while requests keep arriving, whole steps while the mailbox is quiet.
    // The warm walk itself is gone (the owner, 2026-12-28: a put no longer waits for the walk, manifestus `puts_early`, and a walk that read from RAM had not read the media, which is the walk's one job as a check): every host walk reads the media now, so `fast` holds only on a device that answers a block in that time.
    // It starts fast, so a held walk takes the step or two that find out which it is.
    let mut fast = true;
    macro_rules! walk_step {
        () => {{
            let asked = if fast || !pressed { manifestus::hamt::WALK_STEP } else { WALK_SHORT };
            let t_step = std::time::Instant::now();
            let stepped = reopen.step(&mut slot, asked);
            pressed = false;
            let d = t_step.elapsed();
            walk_cost = (walk_cost.0 + 1, walk_cost.1 + d, if d > walk_cost.2 { d } else { walk_cost.2 });
            fast = d.as_micros() < (asked as u128) << 6;
            stepped
        }};
    }
    // A FAST walk's share once it is free or a write waits for it: steps one after another for as long as the turn of requests before them took, and never less than sixteen milliseconds, then the next turn.
    // One step a turn was not a share: Photon's row loader asks a page at a time, a tenth of a second each, and 0.66 s of walk took four seconds to end behind it with the first write of the launch waiting (2026-12-27).
    // A walk that is not fast takes its one step, as before.
    let mut served_last = std::time::Duration::ZERO;
    macro_rules! walk_share {
        () => {{
            let t_share = std::time::Instant::now();
            // The floor is the walk's pace, not a guard: a turn of microseconds would give the walk one step, and a walk of a hundred steps a hundred turns.
            let share = if served_last.as_millis() > 1 << 4 { served_last } else { std::time::Duration::from_millis(1 << 4) };
            loop {
                let stepped = walk_step!();
                if !matches!(stepped, Ok(false)) || !fast || t_share.elapsed() >= share {
                    break stepped;
                }
            }
        }};
    }
    loop {
        // Idle: a step of the walk while it is unfinished, else block for one op. Busy: drain whatever queued while the last op ran.
        if pending.is_empty() {
            if (walk_free || fast) && !vault!().settled() {
                match rx.try_recv() {
                    Ok(op) => {
                        pressed = true;
                        pending.push_back(op)
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        let stepped = walk_step!();
                        match stepped {
                            Ok(true) => log::info!("kete: vault walk finished {} ms after the open: {} step(s) in {} ms (the longest {} ms), beside {} turn(s) of requests in {} ms (the longest {} ms)", walk_started.elapsed().as_millis(), walk_cost.0, walk_cost.1.as_millis(), walk_cost.2.as_millis(), served_cost.0, served_cost.1.as_millis(), served_cost.2.as_millis()),
                            Ok(false) => {}
                            // Left unsettled: the next write tries again and carries the error to its caller.
                            Err(e) => {
                                log::warn!("kete: vault walk failed ({e}) — the next write retries it");
                                match rx.recv() {
                                    Ok(op) => pending.push_back(op),
                                    Err(_) => return,
                                }
                            }
                        }
                        continue;
                    }
                }
            } else {
                let worked: std::time::Duration = busy.iter().map(|b| b.1).sum();
                if worked.as_millis() >= 1 << 10 {
                    let ms = |i: usize| busy[i].1.as_millis();
                    log::info!("kete: {} ms of vault work in the last {} ms: {} read(s) {} ms, {} key(s) in batches {} ms, {} key listing(s) {} ms, {} commit(s) {} ms appending {} block(s), reclaim after {} of them {} ms", worked.as_millis(), busy_since.get().elapsed().as_millis(), busy[0].0, ms(0), busy[1].0, ms(1), busy[2].0, ms(2), busy[3].0, ms(3), appended, busy[4].0, ms(4));
                    busy = [(0u64, std::time::Duration::ZERO); 5];
                    appended = 0;
                }
                match rx.recv() {
                    Ok(op) => pending.push_back(op),
                    Err(_) => return,
                }
                if busy.iter().all(|b| b.0 == 0) {
                    busy_since.set(std::time::Instant::now());
                }
            }
        }
        while let Ok(op) = rx.try_recv() {
            pressed = true;
            pending.push_back(op);
        }
        // A fast walk's share ahead of this turn of requests once the app's edge has passed (`walk_share`, above); held, it steps only while the mailbox is empty. A refusal is left for the next write to meet and carry.
        if fast && walk_free && !vault!().settled() {
            if let Ok(true) = walk_share!() {
                log::info!("kete: vault walk finished {} ms after the open, between requests: {} step(s) in {} ms (the longest {} ms)", walk_started.elapsed().as_millis(), walk_cost.0, walk_cost.1.as_millis(), walk_cost.2.as_millis());
            }
        }
        // Answer every queued read (their mutual order preserved), then GATHER every queued mutation into one ordered batch and land it under (usually) one commit. GROUP COMMIT, SAFE FORM (2026-09-02; the 2026-08-21 revert's homework got done in manifestus): the reverted 1944ebe starved the rollback fence because a batch's appends piled up before ONE commit and the fence only slides on commit — manifestus's put ladder now commits MID-LADDER on Fenced (that IS how the fence rises, vault.rs put_no_commit), so a batch degrades toward commit-per-write under fence pressure and never past it. The batch is drained-and-committed within this cycle, never held open across cycles. The flush is size-independent (~900ms on busy BTRFS, 53 bytes = 22KB), so N ops under one commit turn N flushes into one — the 2026-09-02 field day measured 2-5s PER 322-byte put with every vault caller serialized behind it.
        let mut batch: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::new();
        let mut replies: Vec<std::sync::mpsc::Sender<Result<(), String>>> = Vec::new();
        let t_served = std::time::Instant::now();
        let unsettled = !vault!().settled();
        // A write on an unsettled vault waits for the whole walk, and until 2026-12-27 every read that arrived meanwhile waited with it (seconds, on a vault of gigabytes).
        // Now the walk goes a step at a time here too, and what arrived during a step is served before the next: a read waits one step, and sees the gathered writes as it always did.
        loop {
        let t_turn = std::time::Instant::now();
        while let Some(op) = pending.pop_front() {
            match op {
                VaultOp::Walk => walk_free = true,
                VaultOp::Get { addr, reply } => {
                    // A read queued behind a mutation to the same address answers with that mutation's value (the newest gathered so far), so it is as fresh as every write posted before it without waiting for the commit; the read cache's fill rule relies on this (LIB-16, 2026-11-03).
                    let t = std::time::Instant::now();
                    let answer = match batch.iter().rev().find(|(a, _)| *a == addr) {
                        Some((_, pending)) => Ok(pending.clone()),
                        None => vault!().get(&addr).map_err(|e| e.to_string()),
                    };
                    busy[0] = (busy[0].0 + 1, busy[0].1 + t.elapsed());
                    let _ = reply.send(answer);
                }
                VaultOp::GetMany { addrs, reply } => {
                    let t = std::time::Instant::now();
                    let got = get_many(vault!(), &batch, &addrs);
                    busy[1] = (busy[1].0 + addrs.len() as u64, busy[1].1 + t.elapsed());
                    let _ = reply.send(got);
                }
                VaultOp::Degraded { reply } => {
                    let _ = reply.send(vault!().degraded());
                }
                VaultOp::Keys { reply } => {
                    let t = std::time::Instant::now();
                    let keys = vault!().live_keys().map_err(|e| e.to_string());
                    busy[2] = (busy[2].0 + 1, busy[2].1 + t.elapsed());
                    let _ = reply.send(keys);
                }
                VaultOp::Stats { reply } => {
                    // The live set's numbers are the walk's: finish it (best-effort; an unsettled vault reports what it knows).
                    let _ = reopen.settle(&mut slot);
                    let _ = reply.send(vault!().engine_stats());
                }
                VaultOp::Put { addr, stored, reply } => {
                    batch.push((addr, Some(stored)));
                    replies.push(reply);
                }
                VaultOp::Delete { addr, reply } => {
                    batch.push((addr, None));
                    replies.push(reply);
                }
                VaultOp::Batch { items, reply } => {
                    batch.extend(items);
                    replies.push(reply);
                }
                VaultOp::Transform { addr, f, reply } => {
                    // The value as a Get queued here would see it: a mutation gathered ahead of it first.
                    let current = match batch.iter().rev().find(|(a, _)| *a == addr) {
                        Some((_, pending)) => Ok(pending.clone()),
                        None => vault!().get(&addr).map_err(|e| e.to_string()),
                    };
                    match current {
                        Ok(current) => match f(current) {
                            Some(stored) => {
                                batch.push((addr, Some(stored)));
                                replies.push(reply);
                            }
                            None => {
                                let _ = reply.send(Ok(()));
                            }
                        },
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
            }
        }
        served_last = t_turn.elapsed();
        if batch.is_empty() || vault!().settled() {
            break;
        }
        // PUTS BEFORE THE WALK (manifestus 88dcdc5, `Vault::puts_early`; the owner, 2026-12-28): a batch of puts alone appends into the clean space the head's entry records and commits at once, so it does not stand here for the walk. A batch with a removal in it needs the live set and waits as before.
        if vault!().puts_early() && batch.iter().all(|(_, v)| v.is_some()) {
            break;
        }
        // A WAITING WRITE'S WALK TAKES WHOLE STEPS: its caller stands still until the walk ends (Photon's draws, on the thread that wrote), and the reads that keep arriving beside it are a loader's pages, which can wait a step each; taking the short step for them stretched 4.8 s of walk to 7.7 s of standing still (2026-12-27).
        pressed = false;
        // A refusal ends the stepping: the settle below meets the same one and carries it to the batch's callers.
        let stepped = walk_share!();
        match stepped {
            Ok(true) => log::info!("kete: vault walk finished {} ms after the open, ahead of a write: {} step(s) in {} ms (the longest {} ms)", walk_started.elapsed().as_millis(), walk_cost.0, walk_cost.1.as_millis(), walk_cost.2.as_millis()),
            Ok(false) => {}
            Err(_) => break,
        }
        while let Ok(op) = rx.try_recv() {
            pressed = true;
            pending.push_back(op);
        }
        }
        if unsettled {
            let d = t_served.elapsed();
            served_cost = (served_cost.0 + 1, served_cost.1 + d, if d > served_cost.2 { d } else { served_cost.2 });
        }
        if !batch.is_empty() {
            let t = std::time::Instant::now();
            let ops = batch.len();
            let bytes: usize = batch.iter().map(|(_, v)| v.as_ref().map_or(0, |b| b.len())).sum();
            // Puts alone on a vault that takes them before its walk go as they are; anything else finishes the walk first, and a refusal there is the reopen's to answer.
            let early = vault!().puts_early() && batch.iter().all(|(_, v)| v.is_some());
            let plow_was = vault!().engine_stats().plow;
            // An early batch that fails goes again the ordinary way: where the failure was a torn block met by the walk it finished on the way (no room, a residence to tend), the settle meets the same refusal and the repair reopen answers it in this call, not in the next write's. A put already landed is skipped (the engine's rule), and a failure that is the device's comes back the same from the second try.
            let r = match early.then(|| apply_growing(vault!(), &batch)) {
                Some(Ok(())) => Ok(()),
                Some(Err(_)) | None => reopen.settle(&mut slot).and_then(|()| apply_growing(vault!(), &batch)),
            };
            busy[3] = (busy[3].0 + 1, busy[3].1 + t.elapsed());
            let ms = t.elapsed().as_millis();
            // The plow only ever advances (manifestus tract.rs: monotone totals since genesis), so the difference is the blocks this batch's commits took, a grow's or a reap's moves among them.
            let blocks = vault!().engine_stats().plow - plow_was;
            appended += blocks;
            if ms > 200 {
                log::warn!(
                    "kete: SLOW commit — {} op(s), {} bytes, {} block(s) appended in {}ms (every vault caller blocked behind it)",
                    ops, bytes, blocks, ms
                );
            } else if ops > 1 {
                log::info!("kete: group commit — {} op(s), {} bytes, {} block(s) appended in {}ms", ops, bytes, blocks, ms);
            }
            // One shared verdict: the batch is one commit, so its ops share one fate. A per-op verdict would be a lie — a mid-ladder heartbeat may have landed a prefix early, but "early" is still durable, and an error means the caller must treat its op as unwritten either way.
            for reply in replies {
                let _ = reply.send(r.clone());
            }
            // The batch's callers are answered; reclaim belongs here, between batches, not inside the next caller's commit.
            // Reclaim reads the live set, so on a vault whose walk is still going it would finish the whole walk here, behind an early put that was let thru to avoid exactly that: it waits for a batch after the walk.
            if vault!().settled() {
                let t = std::time::Instant::now();
                reclaim_while_idle(vault!(), &rx, &mut pending);
                busy[4] = (busy[4].0 + 1, busy[4].1 + t.elapsed());
            }
        }
    }
}

/// A GetMany on the host: each address answered exactly as a Get queued at this point would be (a mutation gathered ahead of it first, LIB-16), in the order asked, all in one turn of the librarian; the first error ends it, as it would end a loop of Gets.
/// Asking the engine in address order instead (so neighbouring walks share index nodes in the mirror's block cache) measured no faster on pages of 128 rows (2026-11-20, two runs on a SATA SSD: 604 ms sorted, 565 ms as asked, for 2340 rows), so the order is the caller's.
/// What the engine costs per key is its own: one index walk and the leaf, each block a device read under O_DIRECT once out of the mirror's cache (docs/get-many.md, "What a batch saves on the host").
#[cfg(not(target_os = "ferros"))]
fn get_many(
    vault: &mut Vault<FileDev, FileDev>,
    gathered: &[([u8; 32], Option<Vec<u8>>)],
    addrs: &[[u8; 32]],
) -> Result<Vec<Option<Vec<u8>>>, String> {
    addrs
        .iter()
        .map(|addr| match gathered.iter().rev().find(|(a, _)| a == addr) {
            Some((_, pending)) => Ok(pending.clone()),
            None => vault.get(addr).map_err(|e| e.to_string()),
        })
        .collect()
}

/// RECLAIM AT THE IDLE EDGE: after a batch's replies are out, while the mailbox stays empty, step the vault's reap ahead one bounded window at a time.
/// The edge is the batch completing; the stops are the first queued op (taken into `pending`, served next), the vault saying it is comfortable, or one full lap of the reap cursor in this idle stretch — no timer anywhere.
/// Field 2026-10-21 (Emma's new phone taking in 256 KiB attachment chunks): with reclaim only inside commits, whichever chunk met the shortage paid the reap, the rescue and the grow — single-op commits of 3.3 s and 5.7 s with every vault caller blocked behind them.
/// A live-heavy tract (reaping cannot pay its way) grows here instead, ahead of the batch that would otherwise grow inside its own commit.
#[cfg(not(target_os = "ferros"))]
fn reclaim_while_idle(
    vault: &mut Vault<FileDev, FileDev>,
    rx: &std::sync::mpsc::Receiver<VaultOp>,
    pending: &mut std::collections::VecDeque<VaultOp>,
) {
    let lap_end = vault.engine_stats().reap + vault.tract_blocks();
    loop {
        match rx.try_recv() {
            Ok(op) => {
                pending.push_back(op);
                return;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => return,
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
        }
        if vault.engine_stats().reap >= lap_end {
            return;
        }
        match vault.reclaim_ahead(eagle_now()) {
            Ok(manifestus::Reclaim::Reaped) => {}
            Ok(manifestus::Reclaim::LiveHeavy) => {
                // PROOF: a tract counts blocks on a real device, far below 2^63, and manifestus doubles it the same way.
                let target = vault.tract_blocks() * 2;
                log::info!(
                    "kete: tract live-heavy at the idle edge — growing {} -> {} blocks ahead of the next batch",
                    vault.tract_blocks(),
                    target
                );
                if let Err(e) = vault.grow(target, eagle_now()) {
                    log::warn!("kete: idle grow failed ({e}) — the next batch's ladder grows instead");
                }
                return;
            }
            Ok(_) => return,
            Err(e) => {
                log::warn!("kete: idle reclaim failed ({e}) — the commit ladders still reclaim inline");
                return;
            }
        }
    }
}

/// Growth-aware batch apply (subsumed the old single-op `put_growing` when the librarian went batch-only): pre-size once for the batch's SUMMED payload, then land the whole ordered op list via `apply_batch` (one commit, mixed puts+deletes), doubling thru TractFull with the same bounded backstop. Order is preserved end to end — callers whose last op is their cleanup edge (rārangi's WAL retire) rely on it.
#[cfg(not(target_os = "ferros"))]
fn apply_growing(
    vault: &mut Vault<FileDev, FileDev>,
    items: &[([u8; 32], Option<Vec<u8>>)],
) -> Result<(), String> {
    const EST_PAYLOAD_PER_BLOCK: u64 = 3072;
    let total: u64 = items.iter().map(|(_, v)| v.as_ref().map_or(0, |b| b.len() as u64)).sum();
    let needed = (total / EST_PAYLOAD_PER_BLOCK) + 64;
    let floor = vault.live_blocks() as u64 + needed;
    let mut target = vault.tract_blocks();
    while target < floor {
        // PROOF: floor is the live blocks plus this batch, far below 2^63, so doubling from a real tract reaches it first.
        target *= 2;
    }
    if target > vault.tract_blocks() {
        log::info!(
            "kete: pre-sizing tract for a {}-byte batch — growing {} -> {} blocks",
            total,
            vault.tract_blocks(),
            target
        );
        vault
            .grow(target, eagle_now())
            .map_err(|e| format!("vault grow: {e}"))?;
    }
    let refs: Vec<(&[u8; 32], Option<&[u8]>)> = items
        .iter()
        .map(|(a, v)| (a, v.as_deref()))
        .collect();
    for _ in 0..40 {
        match vault.apply_batch(&refs, eagle_now()) {
            Err(manifestus::Error::TractFull) => {
                // PROOF: a tract counts blocks on a real device, far below 2^63, and manifestus doubles it the same way.
                let target = vault.tract_blocks() * 2;
                log::info!(
                    "kete: tract full of live data — growing {} -> {} blocks (batch)",
                    vault.tract_blocks(),
                    target
                );
                vault
                    .grow(target, eagle_now())
                    .map_err(|e| format!("vault grow: {e}"))?;
            }
            r => return r.map_err(|e| e.to_string()),
        }
    }
    Err("vault grow loop exhausted — growth is not sticking (batch)".to_string())
}

// ============================================================================ FlatStorage ================================================================

/// All of an app's vault I/O goes thru this struct. Initialized once with the app namespace + vault seed + secret; the dual-ring vault is opened (or formatted) during construction. Callers see only logical keys; vault internals + per-key encryption are managed below.
/// The engine itself lives on the librarian thread (see [`librarian`]); this struct holds the mailbox. The Mutex around the Sender exists only because std's Sender is !Sync — it guards a sub-microsecond `send`, never IO.
pub struct FlatStorage {
    /// `App::id` — feeds `vault_path_name` and the per-key KDF context strings.
    app_id: String,
    /// The IDENTITY seed, when one exists. Per-identity vaults (`new`) carry it from construction; a device-first vault (open_device*) starts None and gains it via [`set_identity`](Self::set_identity) at attest — Nick's key model 2026-08-20: entries are keyed hash(thing|device) pre-attest and hash(thing|device|person) after.
    identity: Mutex<Option<[u8; 32]>>,
    /// The domain key the identity-scope values seal under ([`derive_domain_key`], or the key the identity holder minted): None until the app sets it, and then every write goes under it and every read tries it first (see `open_identity_value`).
    domain_key: Mutex<Option<[u8; 32]>>,
    /// Domain keys this vault sealed under before the current one (a salt that moved from the device scope into the chip, 2026-12-02): reads try them after the current key, and [`convert_to_domain_keys`](Self::convert_to_domain_keys) re-seals what they open. Gone with the process; a later launch with no prior finds everything under the current key.
    prior_domain_keys: Mutex<Vec<[u8; 32]>>,
    /// The 32-byte secret the vault is bound to — mixed into both the vault filename and every per-key encryption key. `tohu::device::device_secret()` locks the vault to this machine; any portable secret (passphrase-derived, identity key) makes a vault that opens on any machine holding that secret.
    secret: [u8; 32],
    /// The librarian's mailbox.
    ops: Mutex<std::sync::mpsc::Sender<VaultOp>>,
    /// The librarian thread itself, joined on drop so the ring is closed, and its cross-process lock released, before the handle is gone (manifestus LIB-07): a drop that returned while the thread was still closing let an immediate reopen of the same ring race the lock and read Busy.
    librarian: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// STORED-bytes read cache, sorted by address for binary search (ciphertext for encrypted vaults — RAM stays as sealed as disk): reads served from here NEVER touch the librarian, so no read ever waits behind a running commit. The 2026-08-21 field capture showed commits at 1-10s under disk load and every UI hitch was a read stuck behind one (render `pre 3772ms`, conversation-open stalls). A write posts its op and then caches the value (read-your-own-writes — a racing reader sees the value that is about to be durable, and a miss queued behind the op is answered from the librarian's gathered batch); a delete caches known-absence, so repeated misses skip the round-trip too; a failed commit drops what it cached. Bounded by [`ReadCache::CAP_BYTES`]: past it the whole cache clears (readers fall thru to the librarian — pure correctness, cold speed).
    read_cache: Mutex<ReadCache>,
    /// Mirrors diverged at open and were replicated back into agreement.
    healed_at_open: bool,
    /// Values LOST by the repair fallback: the strict open (or its walk, stepped by the librarian after a lazy open) refused (torn/reused block behind a committed pointer) and `open_repairing` pruned that many dangling pointers to boot at all; counted when the walk meets it, which may be after the open returned. 0 = nothing lost (clean open, or repair found only stale no-data pointers). Callers surface this to the user — a silent prune is how "storage degraded" turns into a mystery.
    repaired_lost_values: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Whether values are encrypted (per-key XChaCha20-Poly1305) before storage. False = plaintext: the vault still gives integrity + durability (manifestus BLAKE3-seals every block), values are just stored as-is and stay inspectable on disk (e.g. `vsfinfo` on a VSF value). The caller's choice — a plaintext vault is not leaked-file-safe.
    encrypt: bool,
    /// Set once by [`retire`](Self::retire): every later call errs here instead of reaching a librarian or a ring that is gone.
    retired: std::sync::atomic::AtomicBool,
}

impl Drop for FlatStorage {
    /// Close synchronously: hand the librarian a dead mailbox so it leaves its loop, then wait for it, so the ring files are closed and their lock is free the moment this handle is gone.
    fn drop(&mut self) {
        self.close_librarian();
    }
}

/// The engines `open_shared` hands out, by vault filename. `Weak`, so a vault every holder dropped closes normally and a later open builds it fresh.
static OPEN_VAULTS: Mutex<Vec<(String, Weak<FlatStorage>)>> = Mutex::new(Vec::new());

/// The engines `open_device_shared` hands out, by vault filename; the same rule as [`OPEN_VAULTS`].
static OPEN_DEVICE_VAULTS: Mutex<Vec<(String, Weak<FlatStorage>)>> = Mutex::new(Vec::new());

impl FlatStorage {
    /// Post one op to the librarian and wait for its reply — the shared shape of every sync wrapper. A dead librarian (all-senders-dropped teardown racing a call, or a panicked thread) surfaces as a Vault error, the same failure class the old poisoned mutex produced, minus the poisoning.
    fn post<R>(&self, op: VaultOp, reply_rx: std::sync::mpsc::Receiver<R>) -> Result<R, StorageError> {
        self.send_op(op)?;
        reply_rx
            .recv()
            .map_err(|_| StorageError::Vault("vault thread gone".to_string()))
    }

    /// The edge the app's opening reads are done: a walk held by [`hold_walks`] goes from here, between requests. A vault whose walk was never held, or is done, hears nothing new.
    pub fn walk(&self) {
        // A retired vault or a gone librarian has no walk left to free.
        let _ = self.send_op(VaultOp::Walk);
    }

    /// Hand one op to the librarian; a retired vault refuses here, before any mailbox.
    fn send_op(&self, op: VaultOp) -> Result<(), StorageError> {
        if self.is_retired() {
            return Err(StorageError::Vault("vault retired: this device's vault was discarded, and this handle serves nothing".to_string()));
        }
        self.ops
            .lock()
            .map_err(|_| StorageError::Vault("vault mailbox lock poisoned".to_string()))?
            .send(op)
            .map_err(|_| StorageError::Vault("vault thread gone".to_string()))
    }

    /// Swap in a dead mailbox so the librarian leaves its loop once the ops already queued are answered, then wait for it: the ring files are closed and their lock free when this returns.
    fn close_librarian(&self) {
        let (dead, _) = std::sync::mpsc::channel();
        if let Ok(mut ops) = self.ops.lock() {
            drop(std::mem::replace(&mut *ops, dead));
        }
        if let Some(h) = self.librarian.lock().ok().and_then(|mut g| g.take()) {
            // A librarian that panicked has already dropped its vault; there is nothing left to wait for.
            let _ = h.join();
        }
    }

    /// Retire this engine for good, before its files are discarded ([`discard_device_vault`]): every holder of this `Arc` errs from here on instead of reading a dead vault's values or writing into files that are gone.
    /// The librarian closes as at drop, the identity is forgotten, the read cache is emptied and stays shut, and the engine leaves the shared registries, so the next open of the same file builds a fresh engine that serves whichever identity attests next.
    /// Idempotent. A wipe or a release that keeps the process alive calls this; an exit right after the discard does not need to.
    pub fn retire(&self) {
        self.retired.store(true, std::sync::atomic::Ordering::Release);
        if let Ok(mut c) = self.read_cache.lock() {
            c.shut();
        }
        if let Ok(mut g) = self.identity.lock() {
            *g = None;
        }
        for reg in [&OPEN_VAULTS, &OPEN_DEVICE_VAULTS] {
            if let Ok(mut r) = reg.lock() {
                r.retain(|(_, w)| !std::ptr::eq(w.as_ptr(), self));
            }
        }
        self.close_librarian();
    }

    /// Whether [`retire`](Self::retire) has run on this engine.
    pub fn is_retired(&self) -> bool {
        self.retired.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl FlatStorage {
    /// Open an encrypted vault (per-key XChaCha20-Poly1305), keyed on `secret`. `secret` is mixed into both the filename and every value's key, so the same `(app, seed, secret)` reproduces the same vault and decryption anywhere. Pass `tohu::device::device_secret()` to lock the vault to this machine; pass a portable secret (passphrase-derived, identity key) for a vault you can move to or open on another machine.
    pub fn new(app: App, vault_seed: [u8; 32], secret: [u8; 32]) -> Result<Self, StorageError> {
        let filename = tohu::vault_path_name(app.id, &vault_seed, &secret);
        Self::open(app, filename, Some(vault_seed), secret, true)
    }

    /// Open a vault that stores values in **plaintext** — same addressing, durability, and integrity (manifestus still BLAKE3-seals every block), but no per-key encryption, so values stay inspectable on disk. Use for data that isn't secret; do NOT use for secrets (a plaintext vault file is readable by anyone who can read it). `secret` still scopes the vault path (machine-bound or portable, your choice).
    pub fn new_plaintext(app: App, vault_seed: [u8; 32], secret: [u8; 32]) -> Result<Self, StorageError> {
        let filename = tohu::vault_path_name(app.id, &vault_seed, &secret);
        Self::open(app, filename, Some(vault_seed), secret, false)
    }

    /// Open the vault as the ONE process-wide shared engine for its file — every `open_shared` of the same `(app, seed, secret)` returns the same `Arc<FlatStorage>`, so all threads serialize on one engine and one in-RAM state.
    ///
    /// This is the constructor apps must use for any vault reachable from more than one call site: two `new()` engines on the same file are two independent in-RAM states racing the same mirrors — engine A commits, engine B (stale) reads blocks A rewrote → "seal verification failed" mid-session, and B's next commit writes its stale state to BOTH mirrors (read-back-verify checks disk==RAM, not that RAM was right), corrupting the vault at rest. This is exactly how photon's resume-engine + attest-worker-engine pair destroyed a live vault (2026-07-12).
    ///
    /// The registry holds `Weak` refs: a vault fully dropped by every holder closes normally and a later `open_shared` reopens it fresh.
    pub fn open_shared(app: App, vault_seed: [u8; 32], secret: [u8; 32]) -> Result<Arc<Self>, StorageError> {
        let filename = tohu::vault_path_name(app.id, &vault_seed, &secret);
        let mut reg = OPEN_VAULTS
            .lock()
            .map_err(|e| StorageError::Io(std::io::Error::other(format!("vault registry lock: {}", e))))?;
        // Drop dead entries, then look for a live engine on this file.
        reg.retain(|(_, w)| w.strong_count() > 0);
        if let Some((_, w)) = reg.iter().find(|(f, _)| *f == filename) {
            if let Some(live) = w.upgrade() {
                return Ok(live);
            }
        }
        // Held across the open on purpose: a second thread racing this open must wait and receive the same engine, never construct its own.
        let vault = Arc::new(Self::open(app, filename.clone(), Some(vault_seed), secret, true)?);
        reg.push((filename, Arc::downgrade(&vault)));
        Ok(vault)
    }

    /// Open the ONE device vault — exists from FIRST LAUNCH, named from the device secret alone (tohu::device_vault_path_name), no identity required. Device-scope entries (`*_device` methods) work immediately; identity-scope entries unlock via [`set_identity`](Self::set_identity) at attest. Same process-wide shared-engine registry as [`open_shared`](Self::open_shared).
    pub fn open_device_shared(app: App, device_secret: [u8; 32]) -> Result<Arc<Self>, StorageError> {
        Self::open_device_shared_as(app, device_secret, true)
    }

    /// The ONE device vault with its values stored as they are, no per-value seal of kete's: for a host whose own vault already seals this app's entries apart from every other's (ferros: each kist's domain is sealed by the vault process under a key the kernel derives for that kist, VAULT-OUT.md), where a second seal buys nothing and its key has to come from somewhere.
    /// The same registry as [`open_device_shared`](Self::open_device_shared), so a process still holds one engine; a process must open its device vault one way only, since the first open decides what every later caller is handed.
    /// Never on a host where the vault is a file anyone who reads the disk can read.
    pub fn open_device_shared_unsealed(app: App, device_secret: [u8; 32]) -> Result<Arc<Self>, StorageError> {
        Self::open_device_shared_as(app, device_secret, false)
    }

    fn open_device_shared_as(app: App, device_secret: [u8; 32], encrypt: bool) -> Result<Arc<Self>, StorageError> {
        let filename = tohu::device_vault_path_name(app.id, &device_secret);
        let mut reg = OPEN_DEVICE_VAULTS
            .lock()
            .map_err(|e| StorageError::Io(std::io::Error::other(format!("vault registry lock: {}", e))))?;
        reg.retain(|(_, w)| w.strong_count() > 0);
        if let Some((_, w)) = reg.iter().find(|(f, _)| *f == filename) {
            if let Some(live) = w.upgrade() {
                return Ok(live);
            }
        }
        let vault = Arc::new(Self::open(app, filename.clone(), None, device_secret, encrypt)?);
        reg.push((filename, Arc::downgrade(&vault)));
        Ok(vault)
    }

    /// Install the identity seed at attest — identity-scope entries become readable/writable from here on. Idempotent; a DIFFERENT identity than the one already set is refused (one identity per device, D2).
    pub fn set_identity(&self, identity_seed: [u8; 32]) -> Result<(), StorageError> {
        let mut g = self
            .identity
            .lock()
            .map_err(|_| StorageError::Vault("identity lock poisoned".to_string()))?;
        match *g {
            Some(existing) if existing != identity_seed => Err(StorageError::Crypto(
                "vault already bound to a different identity (one identity per device)".to_string(),
            )),
            _ => {
                *g = Some(identity_seed);
                Ok(())
            }
        }
    }

    /// The identity this vault currently serves, if attested.
    pub fn identity(&self) -> Option<[u8; 32]> {
        self.identity.lock().ok().and_then(|g| *g)
    }

    /// Install the domain key the identity-scope values seal under from now on ([`derive_domain_key`], or the key the identity holder minted): writes go under it at once, reads try it first and fall back to the v0 key until [`convert_to_domain_keys`](Self::convert_to_domain_keys) has re-sealed the vault. Idempotent; a different key than the one set is refused.
    pub fn set_domain_key(&self, key: [u8; 32]) -> Result<(), StorageError> {
        let mut g = self
            .domain_key
            .lock()
            .map_err(|_| StorageError::Vault("domain key lock poisoned".to_string()))?;
        match *g {
            Some(existing) if existing != key => Err(StorageError::Crypto("vault already sealing under a different domain key".to_string())),
            _ => {
                *g = Some(key);
                Ok(())
            }
        }
    }

    /// The domain key the identity-scope values seal under, once set.
    pub fn domain_key(&self) -> Option<[u8; 32]> {
        self.domain_key.lock().ok().and_then(|g| *g)
    }

    /// A domain key this vault's values may still be sealed under from before the current one: reads fall back to it and the conversion re-seals from it. The current key is never a prior; a key given twice is kept once.
    pub fn set_prior_domain_key(&self, key: [u8; 32]) -> Result<(), StorageError> {
        if self.domain_key() == Some(key) {
            return Ok(());
        }
        let mut g = self
            .prior_domain_keys
            .lock()
            .map_err(|_| StorageError::Vault("prior domain keys lock poisoned".to_string()))?;
        if !g.contains(&key) {
            g.push(key);
        }
        Ok(())
    }

    fn prior_domain_keys(&self) -> Vec<[u8; 32]> {
        self.prior_domain_keys.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// THE DOMAIN-KEY CONVERSION (owner 2026-12-01, one dated pass): every identity-scope value still sealed under the v0 key is opened and sealed again under the domain key, in place at the same address, each value as one atomic librarian op ([`VaultOp::Transform`]) so a write racing the pass is never overwritten with what the pass read earlier.
    /// Values already under the domain key, device-scope values, and values no key opens are counted and left. Idempotent: run again it re-seals nothing. Err without a domain key or an identity.
    /// Posted in windows so the host librarian group-commits them; the caller runs it off any thread that paints, since a vault of attachments takes a while.
    pub fn convert_to_domain_keys(&self) -> Result<Converted, StorageError> {
        let dk = self.domain_key().ok_or_else(|| StorageError::Crypto("domain-key conversion: no domain key set".to_string()))?;
        let identity = self.identity().ok_or_else(|| StorageError::Crypto("domain-key conversion: identity not set".to_string()))?;
        let priors = Arc::new(self.prior_domain_keys());
        let counts = Arc::new(Mutex::new(Converted::default()));
        // Eight a window: the librarian commits each window as one batch and answers reads between windows, and a window of sixty-four attachment-sized values held the first Ready screen of a converting desktop behind its commits for two and a half minutes (2026-12-02).
        const WINDOW: usize = 1 << 3;
        let addrs = self.live_addrs()?;
        for window in addrs.chunks(WINDOW) {
            let mut waits = Vec::with_capacity(window.len());
            for addr in window {
                let (app_id, secret, encrypt, addr) = (self.app_id.clone(), self.secret, self.encrypt, *addr);
                let counts = counts.clone();
                let priors = priors.clone();
                let f: Box<dyn FnOnce(Option<Vec<u8>>) -> Option<Vec<u8>> + Send> = Box::new(move |stored| {
                    let stored = stored?;
                    let mut c = counts.lock().ok()?;
                    if !encrypt {
                        c.already += 1;
                        return None;
                    }
                    let v1 = derive_domain_addr_key(&app_id, &dk, &addr, &secret);
                    if decrypt_bytes(&stored, &v1).is_ok() {
                        c.already += 1;
                        return None;
                    }
                    let device_ctx = [addr.as_slice(), secret.as_slice()].concat();
                    let device_key = blake3::derive_key(&format!("{}.storage.encryption.device.v1", app_id), &device_ctx);
                    if decrypt_bytes(&stored, &device_key).is_ok() {
                        c.device += 1;
                        return None;
                    }
                    // A prior domain key (the salt moved into the chip) before the v0 key: whichever opens the value, it is re-sealed under the current key.
                    let under_prior = priors.iter().find_map(|p| decrypt_bytes(&stored, &derive_domain_addr_key(&app_id, p, &addr, &secret)).ok());
                    let v0 = derive_addr_key(&app_id, &addr, &identity, &secret);
                    let Some(plain) = under_prior.or_else(|| decrypt_bytes(&stored, &v0).ok()) else {
                        c.unopened += 1;
                        return None;
                    };
                    match encrypt_bytes(&plain, &v1) {
                        Ok(resealed) => {
                            c.resealed += 1;
                            Some(resealed)
                        }
                        Err(_) => {
                            c.unopened += 1;
                            None
                        }
                    }
                });
                let (reply, reply_rx) = std::sync::mpsc::channel();
                self.send_op(VaultOp::Transform { addr, f, reply })?;
                if let Ok(mut c) = self.read_cache.lock() {
                    c.remove(&addr);
                }
                waits.push((addr, reply_rx));
            }
            for (addr, reply_rx) in waits {
                let verdict = reply_rx
                    .recv()
                    .map_err(|_| StorageError::Vault("vault thread gone".to_string()))
                    .and_then(|r| r.map_err(StorageError::Vault));
                if let Ok(mut c) = self.read_cache.lock() {
                    c.remove(&addr);
                }
                verdict?;
            }
        }
        let out = *counts.lock().map_err(|_| StorageError::Vault("conversion counts lock poisoned".to_string()))?;
        Ok(out)
    }

    /// On ferros: this process's vault scope, through the kernel (`ferros.rs`), entries by the addresses kete derives; `filename`, which tells one vault from another on a host, is not needed — the identity and device derivations never meet.
    #[cfg(target_os = "ferros")]
    fn open(app: App, _filename: String, identity: Option<[u8; 32]>, secret: [u8; 32], encrypt: bool) -> Result<Self, StorageError> {
        let store = ferros::KernelStore::open().ok_or_else(|| StorageError::Vault("ferros: this process holds no vault scope (spawn it with --store)".to_string()))?;
        let (tx, rx) = std::sync::mpsc::channel();
        let librarian = std::thread::Builder::new()
            .name("kete-librarian".to_string())
            .spawn(move || ferros::librarian(store, rx))
            .map_err(StorageError::Io)?;
        Ok(Self {
            app_id: app.id.to_string(),
            identity: Mutex::new(identity),
            domain_key: Mutex::new(None),
            prior_domain_keys: Mutex::new(Vec::new()),
            secret,
            ops: Mutex::new(tx),
            librarian: Mutex::new(Some(librarian)),
            read_cache: Mutex::new(ReadCache::new()),
            healed_at_open: false,
            repaired_lost_values: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            encrypt,
            retired: std::sync::atomic::AtomicBool::new(false),
        })
    }

    #[cfg(not(target_os = "ferros"))]
    fn open(app: App, filename: String, identity: Option<[u8; 32]>, secret: [u8; 32], encrypt: bool) -> Result<Self, StorageError> {
        let paths = vault_paths(app.dir, &filename)?;

        for p in &paths {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let blocks = (1u64 << HOST_RING_LOG2) + INITIAL_TRACT_BLOCKS;
        let opened = std::time::Instant::now();
        let mut a = FileDev::create(&paths[0], blocks)?;
        let mut b = FileDev::create(&paths[1], blocks)?;

        // Converge divergent mirrors (stale restore, missed writes, fresh second file) BEFORE composing them — block-level, verified, idempotent.
        // The heal is best-effort by definition: its live walk is strict, so a torn block behind a committed pointer aborts it — and that same tear is exactly what the repair-open below survives. A replicate failure must never block boot (field 2026-08-25: it front-ran the open and made the whole vault unbootable).
        let (healed, sides) = match manifestus::verified_replicate_reporting(&mut a, &mut b, HOST_RING_LOG2) {
            Ok(h) => h,
            Err(e) => {
                log::warn!("kete: mirror replicate failed ({e}) — skipping the heal, the open path decides");
                (manifestus::Replicated::default(), None)
            }
        };
        let healed_at_open = healed != manifestus::Replicated::default();
        let replicated_ms = opened.elapsed().as_millis();
        if healed_at_open {
            log::info!(
                "kete: mirrors diverged at open — replicated {} spine + {} tract blocks",
                healed.spine_copied,
                healed.tract_copied
            );
            // Which copy was behind, and by how much: the generation is the count of commits, so the gap is how many the loser missed, and `none` is a copy holding no vault at all (a new or emptied file).
            if let Some(s) = sides {
                let said = |g: Option<u64>| g.map_or("none".to_string(), |g| g.to_string());
                let (winner, loser) = if s.a_into_b { ("first", "second") } else { ("second", "first") };
                log::info!(
                    "kete: the {} copy was copied over the {} — first copy: generation {}, {} blocks, direct I/O {}; second copy: generation {}, {} blocks, direct I/O {}",
                    winner,
                    loser,
                    said(s.gen_a),
                    s.blocks_a,
                    a.direct(),
                    said(s.gen_b),
                    s.blocks_b,
                    b.direct()
                );
            }
        }

        // Strict open first, LAZY (2026-10-25): the head is read here and the index walk that finds what is live is stepped on the librarian between requests (see `librarian`), so the open costs the same at any size — the walk read one leaf per entry, 1.3 s at eight thousand on a desktop SSD, before the app's first read. Its refusals (a torn or reused block behind a committed pointer — a kill mid-flush, a fence-era relocation gone bad) now come from the walk, and the librarian meets them with the repair open; one met here takes it at once. Field 2026-08-25: the Mac's device vault died "seal verification failed" on every boot for half an hour when ONE dangling pointer would have pruned. The repair path commits the pruned index, so the cost is exactly the already-lost values, counted and surfaced — never the vault.
        let lost = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reopen = Reopen { paths: paths.clone(), blocks, lost: lost.clone() };
        // UnlinkOnly (see manifestus::DeletePolicy): kete's host profile runs on files over CoW filesystems and vendor-FTL flash — delete is space reclamation, the boot-gated vault key is the security boundary. The ZeroIsErase arm belongs to a future kete-on-owned-NAND profile (ferros on hardware we command), which must choose it consciously at ITS open site.
        let vault = match Vault::open_lazy(Mirror::new(a, b).with_events(Box::new(LogSink)).with_cache_blocks(HOST_CACHE_BLOCKS), HOST_RING_LOG2, eagle_now(), manifestus::DeletePolicy::UnlinkOnly) {
            Ok(v) => v,
            Err(e @ (manifestus::Error::Seal | manifestus::Error::Corrupt(_))) => reopen.repair(&e)?,
            Err(e) => return Err(e.into()),
        };
        // What an open costs, by part: the mirrors' resync, then the engine's own open (its index walk).
        log::info!("kete: vault open in {} ms ({} ms resyncing the mirrors{}), its walk to follow between requests", opened.elapsed().as_millis(), replicated_ms, if healed_at_open { ", which had diverged" } else { "" });
        // Hand the engine to its librarian — from here on, only that thread touches manifestus.
        let (tx, rx) = std::sync::mpsc::channel();
        let librarian = std::thread::Builder::new()
            .name("kete-librarian".to_string())
            .spawn(move || librarian(vault, rx, reopen))
            .map_err(|e| StorageError::Io(e))?;
        Ok(Self {
            app_id: app.id.to_string(),
            identity: Mutex::new(identity),
            domain_key: Mutex::new(None),
            prior_domain_keys: Mutex::new(Vec::new()),
            secret,
            ops: Mutex::new(tx),
            librarian: Mutex::new(Some(librarian)),
            read_cache: Mutex::new(ReadCache::new()),
            healed_at_open,
            repaired_lost_values: lost,
            encrypt,
            retired: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Post one WRITE-side op: send it, then apply `cache` under the cache lock, then wait for the librarian's verdict; on a failed commit (or a dead librarian) every address in `addrs` is dropped from the cache, so a value that never became durable is never served from RAM (LIB-16, 2026-11-03).
    /// Send BEFORE caching: a reader that misses after the cache change then has its Get queued behind this op, and the librarian answers it from the gathered batch, so no fill can land an older value over the one cached here.
    fn post_write(
        &self,
        op: VaultOp,
        reply_rx: std::sync::mpsc::Receiver<Result<(), String>>,
        addrs: &[[u8; 32]],
        cache: impl FnOnce(&mut ReadCache),
    ) -> Result<(), StorageError> {
        self.send_op(op)?;
        if let Ok(mut c) = self.read_cache.lock() {
            cache(&mut c);
        }
        let verdict = reply_rx
            .recv()
            .map_err(|_| StorageError::Vault("vault thread gone".to_string()))
            .and_then(|r| r.map_err(StorageError::Vault));
        if verdict.is_err() {
            if let Ok(mut c) = self.read_cache.lock() {
                for addr in addrs {
                    c.remove(addr);
                }
            }
        }
        verdict
    }

    /// [`post_write`](Self::post_write) for a Batch: every item is cached (a put's value, a delete's absence) once the batch is posted, and dropped again if the commit fails.
    fn post_write_batch(&self, items: Vec<([u8; 32], Option<Vec<u8>>)>) -> Result<(), StorageError> {
        let cached: Vec<([u8; 32], Option<Vec<u8>>)> = items.clone();
        let addrs: Vec<[u8; 32]> = items.iter().map(|(a, _)| *a).collect();
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Batch { items, reply }, reply_rx, &addrs, |c| {
            for (addr, stored) in cached {
                c.put(addr, stored);
            }
        })
    }

    /// The cached stored bytes at `addr` (`Some(None)` = known absent) and the cache generation the lookup was made at, which a miss hands back to [`cache_fill`](Self::cache_fill).
    fn cache_lookup(&self, addr: &[u8; 32]) -> (Option<Option<Vec<u8>>>, u64) {
        match self.read_cache.lock() {
            Ok(c) => (c.lookup(addr), c.generation()),
            Err(_) => (None, 0),
        }
    }

    /// Install what the librarian answered for a miss looked up at generation `posted`, unless a write since could make it stale (see [`ReadCache::fill`]).
    fn cache_fill(&self, addr: [u8; 32], stored: Option<Vec<u8>>, posted: u64) {
        if let Ok(mut c) = self.read_cache.lock() {
            c.fill(addr, stored, posted);
        }
    }
}

/// One cached address: its STORED bytes (`None` = known absent) and the cache generation it was installed at.
struct CacheEntry {
    addr: [u8; 32],
    stored: Option<Vec<u8>>,
    generation: u64,
}

/// The read cache's body: STORED bytes by address, sorted for binary search, plus the bookkeeping that keeps a librarian round trip from overwriting a newer write and keeps the byte cap honest (LIB-16, 2026-11-03).
///
/// Every write-side change (a put, an absence marker, a drop, a clear) bumps `generation` and stamps what it installs. A read that misses records the generation it looked up at, posts its Get, and offers the answer to [`fill`](Self::fill), which refuses it when the slot was stamped by a later write or when any entry was removed since (a removed entry leaves no stamp to compare against, so `purged` stands in for every address).
pub(crate) struct ReadCache {
    entries: Vec<CacheEntry>,
    /// Sum of the cached value bytes, kept as a running total: a put costs its binary search, never a scan of every entry.
    held: usize,
    /// Bumped by every write-side change; what a fill compares its lookup generation against.
    generation: u64,
    /// The generation of the latest drop or clear.
    purged: u64,
    /// Set by [`shut`](Self::shut) when the engine retires: every lookup misses and nothing is installed again.
    closed: bool,
}

impl ReadCache {
    /// Read-cache size ceiling (sum of cached value bytes). The whole vault is tens of MB in practice, so a warm session fits; a bulk-content future (avatars, attachments) hits the cap and clears — correctness never depends on residency.
    const CAP_BYTES: usize = 1 << 26;

    fn new() -> Self {
        Self { entries: Vec::new(), held: 0, generation: 0, purged: 0, closed: false }
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    /// Cached value bytes held right now.
    #[cfg(test)]
    fn held(&self) -> usize {
        self.held
    }

    fn find(&self, addr: &[u8; 32]) -> Result<usize, usize> {
        self.entries.binary_search_by(|e| e.addr.cmp(addr))
    }

    /// The cached stored bytes at `addr` (`Some(None)` = known absent).
    fn lookup(&self, addr: &[u8; 32]) -> Option<Option<Vec<u8>>> {
        if self.closed {
            return None;
        }
        self.find(addr).ok().map(|i| self.entries[i].stored.clone())
    }

    /// A write's value (or absence marker) for `addr`: stamped with a fresh generation, so every fill looked up before it is refused.
    fn put(&mut self, addr: [u8; 32], stored: Option<Vec<u8>>) {
        if self.closed {
            return;
        }
        self.generation += 1;
        let incoming = stored.as_ref().map_or(0, |v| v.len());
        // WHY: a single value past the cap is not cached, else the cap would hold for every value but this one.
        // PROOF: `install` clears the cache only when the OTHER entries plus this one exceed the cap, so an entry larger than the cap on its own would be installed into an empty cache and sit there, over the cap, until the next put.
        if incoming > Self::CAP_BYTES {
            self.remove(&addr);
            return;
        }
        let generation = self.generation;
        self.install(addr, stored, incoming, generation);
    }

    /// The librarian's answer for a miss looked up at generation `posted`: installed only if no write could have outrun it, i.e. the slot carries no later stamp and nothing was removed since the lookup.
    fn fill(&mut self, addr: [u8; 32], stored: Option<Vec<u8>>, posted: u64) {
        if self.closed {
            return;
        }
        if self.purged > posted {
            return;
        }
        if let Ok(i) = self.find(&addr) {
            if self.entries[i].generation > posted {
                return;
            }
        }
        let incoming = stored.as_ref().map_or(0, |v| v.len());
        // WHY: same cap rule as `put`; a fill of an oversized value is simply not cached (there is nothing newer to drop, since any later write would have refused this fill above).
        if incoming > Self::CAP_BYTES {
            return;
        }
        self.install(addr, stored, incoming, posted);
    }

    /// Replace or insert the entry, keeping `held` exact; when the entries present plus this one would pass the cap, the cache clears first (readers fall thru to the librarian — pure correctness, cold speed).
    fn install(&mut self, addr: [u8; 32], stored: Option<Vec<u8>>, incoming: usize, generation: u64) {
        match self.find(&addr) {
            Ok(i) => {
                let outgoing = self.entries[i].stored.as_ref().map_or(0, |v| v.len());
                if self.held - outgoing + incoming > Self::CAP_BYTES {
                    self.clear();
                    self.entries.push(CacheEntry { addr, stored, generation });
                } else {
                    self.held -= outgoing;
                    self.entries[i].stored = stored;
                    self.entries[i].generation = generation;
                }
            }
            Err(i) => {
                if self.held + incoming > Self::CAP_BYTES {
                    self.clear();
                    self.entries.push(CacheEntry { addr, stored, generation });
                } else {
                    self.entries.insert(i, CacheEntry { addr, stored, generation });
                }
            }
        }
        self.held += incoming;
    }

    /// Remove the entry at `addr` and refuse every fill looked up before now: the slot keeps no stamp once it is empty.
    fn remove(&mut self, addr: &[u8; 32]) {
        self.generation += 1;
        self.purged = self.generation;
        if let Ok(i) = self.find(addr) {
            let outgoing = self.entries[i].stored.as_ref().map_or(0, |v| v.len());
            self.held -= outgoing;
            self.entries.remove(i);
        }
    }

    /// Remove every entry and refuse every fill looked up before now.
    fn clear(&mut self) {
        self.generation += 1;
        self.purged = self.generation;
        self.entries.clear();
        self.held = 0;
    }

    /// Empty the cache and keep it empty: a retired engine serves nothing from RAM either.
    fn shut(&mut self) {
        self.clear();
        self.closed = true;
    }
}

impl FlatStorage {

    /// Write data under a logical **string** key. Hashes the key to a 32-byte vault address (so the string never reaches disk), then delegates to [`write_addr`](Self::write_addr). For callers whose key is genuinely a string (table/pk/seq, e.g. rārangi). Callers that already hold a 32-byte address (a seed, a conversation id) should use [`write_addr`](Self::write_addr) directly rather than text-encoding it first.
    pub fn write(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        self.write_addr(&self.derive_entry_key(key), data)
    }

    /// Read the value for a logical **string** key. See [`write`](Self::write) for when to use this vs. [`read_addr`](Self::read_addr).
    pub fn read(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.read_addr(&self.derive_entry_key(key))
    }

    /// Remove a logical **string** key. See [`write`](Self::write) for when to use this vs. [`delete_addr`](Self::delete_addr).
    pub fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.delete_addr(&self.derive_entry_key(key))
    }

    /// Write data at a caller-supplied 32-byte vault **address**. For callers who already hold the address as bytes (an identity seed, a conversation id) — no text-encoding round-trip. Encrypts with the per-address XChaCha20-Poly1305 key; durable on return (a spine generation references the new state on at least one verified mirror). The address is the AEAD key input, so a value written here reads back identically whether reached via this method or via [`write`](Self::write) with a string that hashes to the same address.
    /// Encrypt runs HERE on the caller's thread — the librarian only does vault IO, so a big value's AEAD work never delays anyone else's op.
    pub fn write_addr(&self, addr: &[u8; 32], data: &[u8]) -> Result<(), StorageError> {
        let stored = if self.encrypt {
            encrypt_bytes(data, &self.derive_enc_key_for_addr(addr)?).map_err(StorageError::Crypto)?
        } else {
            data.to_vec()
        };
        // Post, then cache: read-your-own-writes — a reader racing this write sees the value about to become durable instead of stalling behind the commit (post_write says why this order).
        let cached = stored.clone();
        let addr = *addr;
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Put { addr, stored, reply }, reply_rx, &[addr], |c| c.put(addr, Some(cached)))
    }

    /// Read the value at a 32-byte vault **address**. Returns `None` if absent. Every block on the path is hash-verified by manifestus.
    /// Reads jump the librarian's queued writes (see [`librarian`]), so this waits for at most one in-flight write — never a persist burst. Decrypt runs on the caller's thread.
    pub fn read_addr(&self, addr: &[u8; 32]) -> Result<Option<Vec<u8>>, StorageError> {
        // Cache first — a hit never touches the librarian, so no read waits behind a running commit (the 2026-08-21 hitches). Decrypt still runs per read; RAM holds only stored bytes.
        let (cached, posted) = self.cache_lookup(addr);
        let stored = match cached {
            Some(hit) => hit,
            None => {
                let (reply, reply_rx) = std::sync::mpsc::channel();
                let fetched = self
                    .post(VaultOp::Get { addr: *addr, reply }, reply_rx)?
                    .map_err(StorageError::Vault)?;
                self.cache_fill(*addr, fetched.clone(), posted);
                fetched
            }
        };
        let Some(stored) = stored else {
            return Ok(None);
        };
        if !self.encrypt {
            return Ok(Some(stored));
        }
        Ok(Some(self.open_identity_value(addr, &stored)?))
    }

    /// Read MANY 32-byte vault **addresses** at once: one answer per address, in the order given, each exactly what [`read_addr`](Self::read_addr) returns for it (`None` when absent).
    /// What a loop of `read_addr` costs once per address this costs once per call: the read cache looked up under one lock and filled under one more, every miss in ONE librarian message (on the host one turn of the engine over the index), and the identity read once for the decrypt pass on the caller's thread.
    /// Err when any address would make `read_addr` fail; when several would fail differently, the vault's errors come before the decrypt ones.
    /// Photon's row loader (a page of 128 rows): 2340 rows took ~470 ms as one `read_addr` each on a desktop, almost none of it the decrypt (2026-11-20).
    pub fn read_addr_batch(&self, addrs: &[[u8; 32]]) -> Result<Vec<Option<Vec<u8>>>, StorageError> {
        let stored = self.fetch_stored_batch(addrs)?;
        if !self.encrypt {
            return Ok(stored);
        }
        // A value present without an identity fails as read_addr's would, an absent one needs none.
        let mut out = Vec::with_capacity(stored.len());
        for (addr, stored) in addrs.iter().zip(stored) {
            let Some(stored) = stored else {
                out.push(None);
                continue;
            };
            out.push(Some(self.open_identity_value(addr, &stored)?));
        }
        Ok(out)
    }

    /// The STORED bytes at each address, in order, as `read_addr` finds them before its decrypt: the cache first (one lock), every miss in one GetMany, what came back offered to the cache (one more lock) under the same fill rule as a single read.
    fn fetch_stored_batch(&self, addrs: &[[u8; 32]]) -> Result<Vec<Option<Vec<u8>>>, StorageError> {
        if addrs.is_empty() {
            return Ok(Vec::new());
        }
        let (mut found, posted): (Vec<Option<Option<Vec<u8>>>>, u64) = match self.read_cache.lock() {
            Ok(c) => (addrs.iter().map(|a| c.lookup(a)).collect(), c.generation()),
            Err(_) => (vec![None; addrs.len()], 0),
        };
        let missed: Vec<usize> = (0..addrs.len()).filter(|&i| found[i].is_none()).collect();
        if !missed.is_empty() {
            let (reply, reply_rx) = std::sync::mpsc::channel();
            let fetched = self
                .post(VaultOp::GetMany { addrs: missed.iter().map(|&i| addrs[i]).collect(), reply }, reply_rx)?
                .map_err(StorageError::Vault)?;
            if let Ok(mut c) = self.read_cache.lock() {
                for (&i, stored) in missed.iter().zip(&fetched) {
                    c.fill(addrs[i], stored.clone(), posted);
                }
            }
            for (i, stored) in missed.into_iter().zip(fetched) {
                found[i] = Some(stored);
            }
        }
        Ok(found.into_iter().map(|f| f.expect("every miss was answered above")).collect())
    }

    /// Remove the value at a 32-byte vault **address**. Blocks zeroed on both mirrors immediately; the plow reaps the slots.
    pub fn delete_addr(&self, addr: &[u8; 32]) -> Result<(), StorageError> {
        // Known-absent in the cache as soon as the op is posted (same read-your-own-writes rule as write_addr).
        let addr = *addr;
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Delete { addr, reply }, reply_rx, &[addr], |c| c.put(addr, None))
    }

    /// Apply MANY put-or-delete addr ops IN ORDER as one librarian batch — (usually) ONE manifestus commit for the lot, instead of one durable round-trip per op. `Some(data)` = put, `None` = delete. This is the transaction shape for rārangi's transact: its apply phase [row puts + catalog + superroot + WAL retire] rode 4-5 serial commits per row before this (the 2026-09-02 field day's 40s message sends); posted as one Batch it is one flush. Encrypt runs on the caller's thread per the write_addr law; every entry hits the read cache once the batch is posted (read-your-own-writes). Durable on return. NOT all-or-nothing under fence pressure (a heartbeat commit can land a prefix early — never out of order); callers needing atomicity anchor on their own journal, exactly as rārangi's WAL does.
    pub fn apply_addr_batch(
        &self,
        items: Vec<([u8; 32], Option<Vec<u8>>)>,
    ) -> Result<(), StorageError> {
        if items.is_empty() {
            return Ok(());
        }
        let mut stored_items: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::with_capacity(items.len());
        for (addr, value) in items {
            match value {
                Some(data) => {
                    let stored = if self.encrypt {
                        encrypt_bytes(&data, &self.derive_enc_key_for_addr(&addr)?)
                            .map_err(StorageError::Crypto)?
                    } else {
                        data
                    };
                    stored_items.push((addr, Some(stored)));
                }
                None => {
                    stored_items.push((addr, None));
                }
            }
        }
        self.post_write_batch(stored_items)
    }

    /// The 32-byte vault address a logical **string** key maps to — for callers (rārangi) that batch string-keyed and addr-keyed ops thru [`apply_addr_batch`](Self::apply_addr_batch) and need the derivation without a write.
    pub fn entry_addr(&self, key: &str) -> [u8; 32] {
        self.derive_entry_key(key)
    }

    /// This vault's identity seed — callers use it as the `scope` for self/global entries. Panics only if called on a device vault before [`set_identity`](Self::set_identity); legacy per-identity vaults always carry it. New code should prefer [`identity()`](Self::identity).
    pub fn vault_seed(&self) -> [u8; 32] {
        self.identity().expect("vault_seed() before set_identity on a device vault")
    }

    /// DEVICE-scope string-key ops — readable from first launch, before any identity exists: the pre-attest state (binding marker, boot settings, reboot capsule, opt-in flags) that used to sprawl as loose files.
    pub fn write_device(&self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        let addr = self.derive_device_entry_key(key);
        let stored = if self.encrypt {
            encrypt_bytes(data, &self.derive_device_enc_key_for_addr(&addr)).map_err(StorageError::Crypto)?
        } else {
            data.to_vec()
        };
        let cached = stored.clone();
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Put { addr, stored, reply }, reply_rx, &[addr], |c| c.put(addr, Some(cached)))
    }

    /// DEVICE-scope read — see [`write_device`](Self::write_device).
    pub fn read_device(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let addr = self.derive_device_entry_key(key);
        let (cached, posted) = self.cache_lookup(&addr);
        let stored = match cached {
            Some(hit) => hit,
            None => {
                let (reply, reply_rx) = std::sync::mpsc::channel();
                let fetched = self
                    .post(VaultOp::Get { addr, reply }, reply_rx)?
                    .map_err(StorageError::Vault)?;
                self.cache_fill(addr, fetched.clone(), posted);
                fetched
            }
        };
        let Some(stored) = stored else {
            return Ok(None);
        };
        if !self.encrypt {
            return Ok(Some(stored));
        }
        let plaintext = decrypt_bytes(&stored, &self.derive_device_enc_key_for_addr(&addr))
            .map_err(StorageError::Crypto)?;
        Ok(Some(plaintext))
    }

    /// DEVICE-scope read of a BULK value ([`write_device_bulk`](Self::write_device_bulk)): straight from the librarian, never the read cache, and nothing added to it. A value written through the cache still reads as cached.
    pub fn read_device_bulk(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let addr = self.derive_device_entry_key(key);
        let (cached, _) = self.cache_lookup(&addr);
        let stored = match cached {
            Some(hit) => hit,
            None => {
                let (reply, reply_rx) = std::sync::mpsc::channel();
                self.post(VaultOp::Get { addr, reply }, reply_rx)?.map_err(StorageError::Vault)?
            }
        };
        let Some(stored) = stored else {
            return Ok(None);
        };
        if !self.encrypt {
            return Ok(Some(stored));
        }
        let plaintext = decrypt_bytes(&stored, &self.derive_device_enc_key_for_addr(&addr)).map_err(StorageError::Crypto)?;
        Ok(Some(plaintext))
    }

    /// DEVICE-scope write of many BULK values as one librarian batch, kept OUT of the read cache: values the caller holds itself and reads back rarely (Mahere's downloaded map cells, Nick 2026-10-25), which through the cache would fill it past its cap and clear everyone's entries with it. A cached entry at one of the keys is dropped once the batch is posted, never left stale, and a fill from a read that looked up before the drop is refused. Durable on return; a read posted before this one may still answer from before the write, so a caller that must read its own writes holds them until this returns.
    pub fn write_device_bulk(&self, entries: &[(String, Vec<u8>)]) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut items: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::with_capacity(entries.len());
        for (key, data) in entries {
            let addr = self.derive_device_entry_key(key);
            let stored = if self.encrypt {
                encrypt_bytes(data, &self.derive_device_enc_key_for_addr(&addr)).map_err(StorageError::Crypto)?
            } else {
                data.clone()
            };
            items.push((addr, Some(stored)));
        }
        let addrs: Vec<[u8; 32]> = items.iter().map(|(a, _)| *a).collect();
        let dropped = addrs.clone();
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Batch { items, reply }, reply_rx, &addrs, |c| {
            for addr in &dropped {
                c.remove(addr);
            }
        })
    }

    /// DEVICE-scope read by ADDRESS (from [`live_addrs`](Self::live_addrs)): the value decrypted as a device-scope entry, for an app taking stock of what its vault holds when it no longer knows every key (Mahere 2026-10-19). An identity-scope value at that address does not decrypt and reads as an error.
    pub fn read_device_addr(&self, addr: &[u8; 32]) -> Result<Option<Vec<u8>>, StorageError> {
        let (reply, reply_rx) = std::sync::mpsc::channel();
        let stored = self.post(VaultOp::Get { addr: *addr, reply }, reply_rx)?.map_err(StorageError::Vault)?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        if !self.encrypt {
            return Ok(Some(stored));
        }
        decrypt_bytes(&stored, &self.derive_device_enc_key_for_addr(addr)).map(Some).map_err(StorageError::Crypto)
    }

    /// Delete MANY values by ADDRESS as one librarian batch (usually one commit): [`delete_device_batch`](Self::delete_device_batch) for addresses found by [`live_addrs`](Self::live_addrs) rather than by key.
    pub fn delete_addr_batch(&self, addrs: &[[u8; 32]]) -> Result<(), StorageError> {
        if addrs.is_empty() {
            return Ok(());
        }
        self.post_write_batch(addrs.iter().map(|a| (*a, None)).collect())
    }

    /// DEVICE-scope delete — see [`write_device`](Self::write_device).
    pub fn delete_device(&self, key: &str) -> Result<(), StorageError> {
        let addr = self.derive_device_entry_key(key);
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Delete { addr, reply }, reply_rx, &[addr], |c| c.put(addr, None))
    }

    /// DEVICE-scope delete of MANY keys as one librarian batch — (usually) one manifestus commit for the lot instead of one durable round trip per key (Mahere 2026-10-18: moving its cell cache, hundreds of thousands of entries, out of the vault). An absent key is a no-op, as for [`delete_device`](Self::delete_device). Durable on return.
    pub fn delete_device_batch(&self, keys: &[String]) -> Result<(), StorageError> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut items: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::with_capacity(keys.len());
        for key in keys {
            let addr = self.derive_device_entry_key(key);
            items.push((addr, None));
        }
        self.post_write_batch(items)
    }

    /// DEVICE-scope write of MANY keys as one librarian batch — (usually) one manifestus commit for the lot instead of one durable round trip per key (Mahere 2026-10-25: a view's cells arrive by the hundred). Encrypted on the caller's thread and visible to reads at once, as for [`write_device`](Self::write_device). Durable on return.
    pub fn write_device_batch(&self, entries: &[(String, Vec<u8>)]) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut items: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::with_capacity(entries.len());
        for (key, data) in entries {
            let addr = self.derive_device_entry_key(key);
            let stored = if self.encrypt {
                encrypt_bytes(data, &self.derive_device_enc_key_for_addr(&addr)).map_err(StorageError::Crypto)?
            } else {
                data.clone()
            };
            items.push((addr, Some(stored)));
        }
        self.post_write_batch(items)
    }

    /// Device-scope entry ADDRESS — a distinct context from the identity-scope entry address, so the two scopes can never collide on a storage slot even for an identical logical key.
    fn derive_device_entry_key(&self, key: &str) -> [u8; 32] {
        blake3::derive_key(&format!("{}.storage.entry.device.v1", self.app_id), key.as_bytes())
    }

    // ======================================================================== Enumeration + raw reads =====================================

    /// Every live entry ADDRESS in the vault, enumerated from the committed trie — complete by construction (manifestus leaves carry their keys), zero domain knowledge needed.
    pub fn live_addrs(&self) -> Result<Vec<[u8; 32]>, StorageError> {
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post(VaultOp::Keys { reply }, reply_rx)?.map_err(StorageError::Vault)
    }

    /// The engine's physique — one librarian message, answered from RAM (the Settings vault page's read).
    pub fn vault_stats(&self) -> Result<manifestus::VaultStats, StorageError> {
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post(VaultOp::Stats { reply }, reply_rx)
    }

    /// The raw STORED bytes at an address — ciphertext and all, no decrypt: a presence probe that needs no key (photon's blob checks).
    pub fn read_stored(&self, addr: &[u8; 32]) -> Result<Option<Vec<u8>>, StorageError> {
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post(VaultOp::Get { addr: *addr, reply }, reply_rx)?
            .map_err(StorageError::Vault)
    }

    /// Carry every live entry of this vault into `new`, a vault founded under a different secret, at the SAME addresses.
    /// Entry addresses never mix the secret in (see `derive_entry_key`), only the value keys do, so each value is opened under this vault's keys and sealed under `new`'s: zero domain knowledge, the old vault untouched.
    /// Device-scope keys are tried first, then identity-scope ones (both vaults must serve the same identity, or none); a value neither key opens is counted and left behind (a repair-open loss or a retired encoding, which the fleet copy replaces).
    /// Posted in bounded batches so the librarian commits a bounded amount at a time. ANDROID ROOT CONVERSION PIN, MIGRATION-EXPIRES: 2027-02-01: photon moves a vault founded under the ANDROID_ID root onto the Widevine root with this.
    pub fn rehome_into(&self, new: &FlatStorage) -> Result<Rehomed, StorageError> {
        if self.identity() != new.identity() {
            return Err(StorageError::Crypto("re-home: the two vaults serve different identities".to_string()));
        }
        if self.encrypt != new.encrypt {
            return Err(StorageError::Crypto("re-home: one vault is sealed and the other is not".to_string()));
        }
        // The new vault seals under the same domain key as this one, so the values it receives open there as they did here.
        if let (Some(dk), None) = (self.domain_key(), new.domain_key()) {
            new.set_domain_key(dk)?;
        }
        // One librarian batch per this many sealed bytes: a vault of attachments re-homes as a run of bounded commits, never one commit the size of the vault.
        const BATCH_BYTES: usize = 1 << 24;
        let mut out = Rehomed::default();
        let mut items: Vec<([u8; 32], Option<Vec<u8>>)> = Vec::new();
        let mut held = 0usize;
        for addr in self.live_addrs()? {
            let Some(stored) = self.read_stored(&addr)? else {
                continue;
            };
            let resealed = if !self.encrypt {
                out.device += 1;
                stored
            } else if let Ok(plain) = decrypt_bytes(&stored, &self.derive_device_enc_key_for_addr(&addr)) {
                out.device += 1;
                encrypt_bytes(&plain, &new.derive_device_enc_key_for_addr(&addr)).map_err(StorageError::Crypto)?
            } else {
                let opened = self.open_identity_value(&addr, &stored).ok();
                match opened {
                    Some(plain) => {
                        out.identity += 1;
                        encrypt_bytes(&plain, &new.derive_enc_key_for_addr(&addr)?).map_err(StorageError::Crypto)?
                    }
                    None => {
                        out.unopened += 1;
                        continue;
                    }
                }
            };
            held += resealed.len();
            items.push((addr, Some(resealed)));
            if held >= BATCH_BYTES {
                new.post_batch(std::mem::take(&mut items))?;
                held = 0;
            }
        }
        if !items.is_empty() {
            new.post_batch(items)?;
        }
        Ok(out)
    }

    /// One librarian batch of already-sealed values, as [`rehome_into`](Self::rehome_into) hands them over.
    fn post_batch(&self, items: Vec<([u8; 32], Option<Vec<u8>>)>) -> Result<(), StorageError> {
        let addrs: Vec<[u8; 32]> = items.iter().map(|(a, _)| *a).collect();
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post_write(VaultOp::Batch { items, reply }, reply_rx, &addrs, |c| c.clear())
    }

    /// How many values the repair-open fallback pruned to boot this vault (0 = clean open or no data lost). Callers surface a nonzero count — the loss already happened; hiding it is the only way to make it worse.
    pub fn repaired_lost_values(&self) -> usize {
        self.repaired_lost_values.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// True if the mirrors diverged at open (and were healed) or a mirror died mid-session.
    pub fn degraded(&self) -> bool {
        if self.healed_at_open || self.repaired_lost_values() > 0 {
            return true;
        }
        let (reply, reply_rx) = std::sync::mpsc::channel();
        self.post(VaultOp::Degraded { reply }, reply_rx).unwrap_or(true)
    }

    // ======================================================================== Internal key derivation ================================================

    /// Per-address AEAD key, IDENTITY scope, for a WRITE: under the domain key when one is set, else the v0 key hash(thing|person|device). Errors when no identity is set (pre-attest): identity-scope data cannot exist before an identity does.
    fn derive_enc_key_for_addr(&self, addr: &[u8; 32]) -> Result<[u8; 32], StorageError> {
        let identity = self.identity().ok_or_else(|| {
            StorageError::Crypto("identity not set — pre-attest entries use the *_device methods".to_string())
        })?;
        Ok(match self.domain_key() {
            Some(dk) => derive_domain_addr_key(&self.app_id, &dk, addr, &self.secret),
            None => derive_addr_key(&self.app_id, addr, &identity, &self.secret),
        })
    }

    /// Open an identity-scope value: under the domain key when one is set, and otherwise, as well as while [`convert_to_domain_keys`](Self::convert_to_domain_keys) has not yet reached this value, under the v0 key.
    /// V0 VALUE KEYS, MIGRATION-EXPIRES: 2027-03-01: every vault is re-sealed under its domain key at the first run of a build that sets one (2026-12-01); from that date the v0 fallback is read by nothing and goes, and with it `derive_addr_key`'s part in reads.
    fn open_identity_value(&self, addr: &[u8; 32], stored: &[u8]) -> Result<Vec<u8>, StorageError> {
        let identity = self.identity().ok_or_else(|| {
            StorageError::Crypto("identity not set — pre-attest entries use the *_device methods".to_string())
        })?;
        if let Some(dk) = self.domain_key() {
            if let Ok(plain) = decrypt_bytes(stored, &derive_domain_addr_key(&self.app_id, &dk, addr, &self.secret)) {
                return Ok(plain);
            }
            for prior in self.prior_domain_keys() {
                if let Ok(plain) = decrypt_bytes(stored, &derive_domain_addr_key(&self.app_id, &prior, addr, &self.secret)) {
                    return Ok(plain);
                }
            }
        }
        decrypt_bytes(stored, &derive_addr_key(&self.app_id, addr, &identity, &self.secret)).map_err(StorageError::Crypto)
    }

    /// Per-address AEAD key, DEVICE scope: hash(thing|device) — readable from first launch, before any identity exists. Distinct KDF context keeps the two scopes disjoint even at an identical address.
    fn derive_device_enc_key_for_addr(&self, addr: &[u8; 32]) -> [u8; 32] {
        let context = [addr.as_slice(), self.secret.as_slice()].concat();
        blake3::derive_key(&format!("{}.storage.encryption.device.v1", self.app_id), &context)
    }

    /// Fixed 32-byte vault entry address for a logical string key. The vault file is already per-(app, handle, device), so no identity material is mixed here — only the app domain + the key.
    fn derive_entry_key(&self, key: &str) -> [u8; 32] {
        derive_entry_addr(&self.app_id, key)
    }
}

// ============================================================================ Vault path resolution ======================================================

/// Vault dir override — platform-neutral (generalized 2026-08-20 from the Android-only version). Two callers: the Android JNI shim (dirs::config_dir() doesn't resolve there; app-private dirs come from the Java side) and TESTS (a test that forgets this writes real 17MB vault rings into the developer's live config dir — the "eight vaults, recent timestamps" field mystery). Tuple is `(primary, shadow)`.
static VAULT_DIRS_OVERRIDE: Mutex<Option<(String, String)>> = Mutex::new(None);

/// Inject the dual-ring vault directories. Android: the JNI shim wires it from native init, before any storage op. Tests: point at a tempdir FIRST — never let a test touch the real config dir.
pub fn set_vault_dirs_override(primary: String, shadow: String) {
    if let Ok(mut g) = VAULT_DIRS_OVERRIDE.lock() {
        *g = Some((primary, shadow));
    }
}

/// Back-compat alias for the JNI shim's existing call site.
#[cfg(target_os = "android")]
pub fn set_android_vault_dirs(primary: String, shadow: String) {
    set_vault_dirs_override(primary, shadow);
}

/// The injected `(primary, shadow)` vault directories, if set. Exposed so a device-clean can wipe the ACTUAL vault dirs on Android — `dirs::config_dir()` doesn't resolve there, so a wipe that walked it would silently no-op.
pub fn android_vault_dirs() -> Option<(String, String)> {
    VAULT_DIRS_OVERRIDE.lock().ok().and_then(|g| g.clone())
}

/// Resolve the two ring paths for the given per-handle filename. Files live under `<config_dir>/<dir>/<filename>.vsf` and `<data_dir>/<dir>/<filename>.vsf`. On Linux + Windows the XDG split gives different directories. On macOS `config_dir()` and `data_dir()` collide; the shadow then shares the directory with `<filename>.shadow.vsf`. On Android the dirs come from the JNI shim.
/// The two physical ring-file paths a vault occupies (config-dir + data-dir, or the shadow-suffixed pair when they coincide), for a given app + vault seed + secret. Exposed so inspection tools (`keteinfo`) can open the same files `FlatStorage` would, without re-deriving the (android-vs-desktop, config-vs-data) path logic. Same inputs as [`FlatStorage::new`].
#[cfg(not(target_os = "ferros"))]
pub fn vault_ring_paths(app: App, vault_seed: &[u8; 32], secret: &[u8; 32]) -> Result<[PathBuf; 2], StorageError> {
    let filename = tohu::vault_path_name(app.id, vault_seed, secret);
    vault_paths(app.dir, &filename)
}

/// What [`FlatStorage::rehome_into`] carried: entries moved as device scope, as identity scope, and left behind because neither key opened them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Rehomed {
    pub device: usize,
    pub identity: usize,
    pub unopened: usize,
}

/// Remove both ring files of the device vault founded under `device_secret`, deleted as the OS deletes (no shred claim). Absent files are not an error.
/// Two callers: a device wipe or release, which outlives the pin below, and the old vault after a re-home (ANDROID ROOT CONVERSION PIN, MIGRATION-EXPIRES: 2027-02-01).
/// The caller first retires every engine of this process that serves the vault ([`FlatStorage::retire`]), or exits right after; an engine left serving it would keep writing into files that are gone.
#[cfg(not(target_os = "ferros"))]
pub fn discard_device_vault(app: App, device_secret: &[u8; 32]) -> std::io::Result<()> {
    let filename = tohu::device_vault_path_name(app.id, device_secret);
    let paths = vault_paths(app.dir, &filename).map_err(|e| std::io::Error::other(e.to_string()))?;
    for p in &paths {
        match std::fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether a device vault founded under `device_secret` is on disk (either ring file present), without opening it.
/// The app's Android root selection asks this for each candidate root before any derivation, so a vault founded under the old root keeps its root (ANDROID ROOT CONVERSION PIN, MIGRATION-EXPIRES: 2027-02-01).
#[cfg(not(target_os = "ferros"))]
pub fn device_vault_present(app: App, device_secret: &[u8; 32]) -> bool {
    let filename = tohu::device_vault_path_name(app.id, device_secret);
    match vault_paths(app.dir, &filename) {
        Ok(paths) => paths.iter().any(|p| p.exists()),
        Err(_) => false,
    }
}

#[cfg(not(target_os = "ferros"))]
fn vault_paths(dir: &str, filename: &str) -> Result<[PathBuf; 2], StorageError> {
    let primary_name = format!("{}.vsf", filename);
    let shadow_name = format!("{}{}.vsf", filename, VAULT_SHADOW_SUFFIX);

    // The override wins on EVERY platform: Android requires it (no XDG dirs), tests use it to stay out of the developer's real config dir.
    let override_dirs = VAULT_DIRS_OVERRIDE
        .lock()
        .map_err(|e| StorageError::Io(std::io::Error::other(format!("vault-dir lock: {}", e))))?
        .clone();
    if let Some(dirs) = override_dirs {
        let primary_dir = PathBuf::from(&dirs.0).join(dir);
        let shadow_dir = if dirs.1.is_empty() {
            primary_dir.clone()
        } else {
            PathBuf::from(&dirs.1).join(dir)
        };
        let primary = primary_dir.join(&primary_name);
        let shadow = if primary_dir == shadow_dir {
            shadow_dir.join(&shadow_name)
        } else {
            shadow_dir.join(&primary_name)
        };
        return Ok([primary, shadow]);
    }

    #[cfg(target_os = "android")]
    {
        return Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Android vault dirs not set — JNI shim must call set_android_vault_dirs",
        )));
    }

    #[cfg(not(target_os = "android"))]
    {
        let primary_dir = dirs::config_dir()
            .ok_or_else(|| {
                StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "config directory not found",
                ))
            })?
            .join(dir);
        let shadow_dir = dirs::data_dir().unwrap_or_else(|| primary_dir.clone()).join(dir);

        let primary = primary_dir.join(&primary_name);
        let shadow = if primary_dir == shadow_dir {
            shadow_dir.join(&shadow_name)
        } else {
            shadow_dir.join(&primary_name)
        };

        Ok([primary, shadow])
    }
}

/// First 8 bytes of a 32-byte identifier as lowercase hex — enough to correlate across logs without dumping whole hashes.
#[cfg(not(target_os = "ferros"))]
fn hex_prefix(bytes: &[u8; 32]) -> String {
    bytes[..8].iter().map(|b| format!("{:02x}", b)).collect()
}

/// The engine's event sink, routed to the log — closes manifestus's "emit-site wiring is the follow-up pass" TODO for the host profile. Every survivable engine event (verify retries, mirror degradation, averted live-laps) becomes a visible log line instead of dying in the NullSink.
#[cfg(not(target_os = "ferros"))]
struct LogSink;

#[cfg(not(target_os = "ferros"))]
impl manifestus::EventSink for LogSink {
    fn emit(&mut self, event: manifestus::StorageEvent) {
        match event {
            // The lap guard fired: an append was about to destroy a block the committed index still references. The value survived — but the clean invariant was broken upstream, and every one of these is a would-have-been dangling pointer (Leviathan's 43, 2026-09-03). LOUD.
            manifestus::StorageEvent::LiveLapAverted { lba } => {
                log::error!("kete: LIVE-LAP AVERTED at lba {} — an append targeted a referenced block and was refused; the value survives, but the clean invariant was broken upstream (report this log)", lba)
            }
            manifestus::StorageEvent::MirrorDegraded => log::warn!("kete: mirror degraded — secondary dropped for the session, running unmirrored"),
            other => log::info!("kete: storage event {:?}", other),
        }
    }
}

/// The commit stamp (`now`) manifestus writes into every spine entry as VSF `e6`: Eagle time in oscillations, which is what that type IS.
/// It was Unix seconds (2026-10-25: every vault commit read as about 1.2 s after the Eagle landed); manifestus only asks that a generation's stamp exceed the head's, and real oscillations (~2.6e18) exceed every Unix second ever stored (~1.7e9), so existing vaults keep that order across the change.
#[cfg(not(target_os = "ferros"))]
fn eagle_now() -> i64 {
    vsf::eagle_time_oscillations()
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: App = App {
        id: "kete-test",
        dir: "kete-test",
    };

    /// Every disk-touching test routes thru the tempdir override — a test that forgets writes REAL vault rings into the developer's home (the "eight vaults, recent timestamps" field mystery, 2026-08-20). Process-global: all tests in one run share one tmp root, but the root is per-PID so a PREVIOUS run's vault files never leak into this run's "fresh vault" assumptions (the identity-gate test found last run's entries and correctly refused to read them pre-identity).
    fn isolate() {
        let root = std::env::temp_dir().join(format!("kete-tests-{}", std::process::id()));
        static CLEAN: std::sync::Once = std::sync::Once::new();
        CLEAN.call_once(|| {
            let _ = std::fs::remove_dir_all(&root); // pid-reuse insurance — once per process, BEFORE any test writes; sibling tests only ever see the fresh root
        });
        set_vault_dirs_override(
            root.join("cfg").to_string_lossy().into_owned(),
            root.join("data").to_string_lossy().into_owned(),
        );
    }

    /// Repair-open fallback (field 2026-08-25): a torn/reused block behind a committed pointer made the strict open refuse the WHOLE vault with "seal verification failed" on every boot. The fallback prunes the dangling pointer and boots. Torn = the newest nonzero tract block corrupted in BOTH mirrors (identical tears — a kill mid-flush hits both sides; a one-sided tear is already healed by verified_replicate before this path is reached).
    #[test]
    fn torn_live_block_opens_via_repair_fallback() {
        isolate();
        let identity = [0xE1u8; 32];
        let secret = [0xE2u8; 32];
        {
            let v = FlatStorage::new(APP, identity, secret).unwrap();
            for i in 0..6u8 {
                v.write(&format!("key/{i}"), &[i; 900]).unwrap();
            }
        } // librarian + files closed

        let paths = vault_ring_paths(APP, &identity, &secret).unwrap();
        // The FIRST nonzero block past the ring region is the oldest live VALUE doc (fresh vault, no wrap — values and index versions append in write order, so the lowest tract block is key/0's data, not the index root). Tear its body (past the seal header) in BOTH files: a value tear is surgical, an index-root tear would cost the whole tree.
        let bytes = std::fs::read(&paths[0]).unwrap();
        let block = 4096usize;
        let tract_first = 1usize << HOST_RING_LOG2;
        let torn = (tract_first..bytes.len() / block)
            .find(|i| bytes[i * block..(i + 1) * block].iter().any(|b| *b != 0))
            .expect("a nonzero tract block exists");
        for p in &paths {
            use std::io::{Seek, Write};
            let mut f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.seek(std::io::SeekFrom::Start((torn * block + block - 8) as u64)).unwrap();
            f.write_all(&[0xA5u8; 8]).unwrap();
        }

        // Reopen (lazily): the walk refuses (Seal) where it meets the tear — at the latest before the first write lands — the fallback prunes and reopens, and the vault WORKS: fresh writes land, surviving keys read.
        let v = FlatStorage::new(APP, identity, secret).unwrap();
        v.write("post-repair", b"alive").unwrap();
        // A put can land before the walk now (manifestus `puts_early`), so the write no longer proves the walk has met the tear: the vault's numbers are the walk's, and asking for them finishes it.
        v.vault_stats().unwrap();
        assert!(v.repaired_lost_values() >= 1, "the torn live block must have cost at least one pruned pointer");
        assert!(v.degraded(), "a repair-open with losses reports degraded");
        assert_eq!(v.read("post-repair").unwrap(), Some(b"alive".to_vec()));
        let mut survivors = 0;
        for i in 0..6u8 {
            if let Ok(Some(val)) = v.read(&format!("key/{i}")) {
                assert_eq!(val, vec![i; 900]);
                survivors += 1;
            }
        }
        assert!(survivors >= 1, "pruning is surgical — the tear must not take the whole vault");
        drop(v);

        // THE REPAIR MUST STICK (field 2026-08-25): the Mac re-pruned the SAME 84 danglings on every boot — the repair commit was a no-op on disk, so the vault re-repaired forever and every mid-session put kept failing. A second reopen must be CLEAN.
        let v2 = FlatStorage::new(APP, identity, secret).unwrap();
        // A write finishes the lazy walk: past it, a repair would have been counted.
        v2.write("second boot", b"clean").unwrap();
        assert_eq!(
            v2.repaired_lost_values(),
            0,
            "the pruned index must be durable — a second boot needing the same repair means the repair never landed"
        );
        assert_eq!(v2.read("post-repair").unwrap(), Some(b"alive".to_vec()));
    }

    #[test]
    fn encrypt_round_trip() {
        let key = [9u8; 32];
        let pt = b"the quick brown fox";
        let blob = encrypt_bytes(pt, &key).unwrap();
        assert_eq!(&blob[..24].len(), &24); // 24-byte XChaCha nonce prefix
        assert_ne!(&blob[24..], &pt[..]); // ciphertext is not the plaintext
        assert_eq!(decrypt_bytes(&blob, &key).unwrap(), pt);
        assert!(decrypt_bytes(&blob, &[8u8; 32]).is_err()); // wrong key fails the AEAD tag
    }

    /// A value sealed under the pre-2026-08-18 ChaCha20-Poly1305 (12-byte nonce) format no longer opens: the read-both reader was dropped.
    #[test]
    fn refuses_legacy_12byte_nonce_format() {
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        let key = [7u8; 32];
        let pt = b"a pre-migration vault value";
        let nonce_bytes = [0x42u8; 12];
        let ct = ChaCha20Poly1305::new((&key).into())
            .encrypt(&Nonce::from(nonce_bytes), &pt[..])
            .unwrap();
        let mut legacy = nonce_bytes.to_vec();
        legacy.extend_from_slice(&ct);
        // The reader is gone (2026-10-17): the right key, the old format — refused, never a second parser.
        assert!(decrypt_bytes(&legacy, &key).is_err());
    }

    #[test]
    fn vault_round_trip() {
        isolate();
        let store = FlatStorage::new(APP, [0x11; 32], [3u8; 32]).unwrap();
        assert!(store.read("k").unwrap().is_none());
        store.write("k", b"value").unwrap();
        assert_eq!(store.read("k").unwrap().as_deref(), Some(&b"value"[..]));
        store.write("k", b"updated").unwrap();
        assert_eq!(store.read("k").unwrap().as_deref(), Some(&b"updated"[..]));
        store.delete("k").unwrap();
        assert!(store.read("k").unwrap().is_none());
    }

    /// The domain-key conversion (2026-12-01): a value sealed under the v0 key still opens once the domain key is set (the dated fallback), the pass re-seals it in place at its address, and then only the domain key opens it; the pass is idempotent and a second domain key is refused.
    #[test]
    fn domain_key_conversion_reseals_in_place() {
        isolate();
        let seed = [0x3Cu8; 32];
        let secret = [5u8; 32];
        let store = FlatStorage::new(APP, seed, secret).unwrap();
        let a = store.entry_addr("row/a");
        store.write_addr(&a, b"under v0").unwrap();
        store.write_device("dev/one", b"device scope").unwrap();
        let dk = derive_domain_key(APP.id, &[0x44; 32], &[0x55; 32]);
        store.set_domain_key(dk).unwrap();
        assert_eq!(store.read_addr(&a).unwrap().as_deref(), Some(&b"under v0"[..]));
        let b = store.entry_addr("row/b");
        store.write_addr(&b, b"under v1").unwrap();
        let stored_b = store.read_stored(&b).unwrap().unwrap();
        assert!(decrypt_bytes(&stored_b, &derive_domain_addr_key(APP.id, &dk, &b, &secret)).is_ok());
        assert_eq!(store.convert_to_domain_keys().unwrap(), Converted { resealed: 1, already: 1, device: 1, unopened: 0 });
        let stored_a = store.read_stored(&a).unwrap().unwrap();
        assert!(decrypt_bytes(&stored_a, &derive_addr_key(APP.id, &a, &seed, &secret)).is_err());
        assert!(decrypt_bytes(&stored_a, &derive_domain_addr_key(APP.id, &dk, &a, &secret)).is_ok());
        assert_eq!(store.read_addr(&a).unwrap().as_deref(), Some(&b"under v0"[..]));
        assert_eq!(store.read_device("dev/one").unwrap().as_deref(), Some(&b"device scope"[..]));
        assert_eq!(store.convert_to_domain_keys().unwrap(), Converted { resealed: 0, already: 2, device: 1, unopened: 0 });
        assert!(store.set_domain_key([1; 32]).is_err());
    }

    /// The salt moves (device scope to chip, 2026-12-02): a value sealed under the earlier domain key still opens once that key is a prior, and the pass re-seals it under the current one.
    #[test]
    fn prior_domain_key_opens_and_converts() {
        isolate();
        let seed = [0x3Du8; 32];
        let secret = [6u8; 32];
        let old = derive_domain_key(APP.id, &[0x44; 32], &[0x55; 32]);
        let new = derive_domain_key(APP.id, &[0x44; 32], &[0x66; 32]);
        let a;
        {
            let store = FlatStorage::new(APP, seed, secret).unwrap();
            store.set_domain_key(old).unwrap();
            a = store.entry_addr("row/a");
            store.write_addr(&a, b"under the old salt").unwrap();
        }
        let store = FlatStorage::new(APP, seed, secret).unwrap();
        store.set_domain_key(new).unwrap();
        assert!(store.read_addr(&a).is_err(), "the old salt's value must not open under the new key alone");
        store.set_prior_domain_key(old).unwrap();
        assert_eq!(store.read_addr(&a).unwrap().as_deref(), Some(&b"under the old salt"[..]));
        assert_eq!(store.convert_to_domain_keys().unwrap(), Converted { resealed: 1, already: 0, device: 0, unopened: 0 });
        let stored = store.read_stored(&a).unwrap().unwrap();
        assert!(decrypt_bytes(&stored, &derive_domain_addr_key(APP.id, &new, &a, &secret)).is_ok());
        assert!(decrypt_bytes(&stored, &derive_domain_addr_key(APP.id, &old, &a, &secret)).is_err());
    }

    /// The batch API: mixed puts+deletes land in order thru one librarian post, read back correctly (thru the cache AND cold from disk), and entry_addr matches the string-key derivation so batched string ops hit the same rows as write/read.
    #[test]
    fn addr_batch_round_trip_and_entry_addr_parity() {
        isolate();
        let seed = [0x2Bu8; 32];
        let secret = [7u8; 32];
        {
            let store = FlatStorage::new(APP, seed, secret).unwrap();
            store.write("doomed", b"to-be-batch-deleted").unwrap();
            let a1 = store.entry_addr("row/one");
            let a2 = store.entry_addr("row/two");
            let doomed = store.entry_addr("doomed");
            store
                .apply_addr_batch(vec![
                    (a1, Some(b"first".to_vec())),
                    (doomed, None),
                    (a2, Some(b"second".to_vec())),
                ])
                .unwrap();
            // entry_addr parity: the string-key read path resolves the batched addr write.
            assert_eq!(store.read("row/one").unwrap().as_deref(), Some(&b"first"[..]));
            assert_eq!(store.read("row/two").unwrap().as_deref(), Some(&b"second"[..]));
            assert!(store.read("doomed").unwrap().is_none(), "batched delete landed");
        }
        // Cold reopen: the batch was durable, not a cache artifact.
        let store = FlatStorage::new(APP, seed, secret).unwrap();
        assert_eq!(store.read("row/one").unwrap().as_deref(), Some(&b"first"[..]));
        assert_eq!(store.read("row/two").unwrap().as_deref(), Some(&b"second"[..]));
        assert!(store.read("doomed").unwrap().is_none());
    }

    #[test]
    fn secret_separates_vaults() {
        // Same app + seed, different device secret → a different vault file, so one device's data is invisible to the other.
        isolate();
        let a = FlatStorage::new(APP, [0x22; 32], [1u8; 32]).unwrap();
        a.write("secret", b"hunter2").unwrap();
        let b = FlatStorage::new(APP, [0x22; 32], [2u8; 32]).unwrap();
        assert!(b.read("secret").unwrap().is_none());
    }

    #[test]
    fn a_full_tract_grows_instead_of_dying() {
        // Write well past the 16MB initial tract with values that stay LIVE (distinct addresses, no deletes) — the plow can reclaim nothing, so without the growth path every write past the lap dies with TractFull (the 2026-08-16 photon field failure). Read a sample back across the growth boundary.
        isolate();
        let store = FlatStorage::new(APP, [0x55; 32], [6u8; 32]).unwrap();
        let chunk = vec![0xCD_u8; 256 * 1024];
        for i in 0u8..96 {
            let addr = [i; 32];
            store.write_addr(&addr, &chunk).unwrap();
        }
        for i in [0u8, 47, 95] {
            let got = store.read_addr(&[i; 32]).unwrap().expect("value survives growth");
            assert_eq!(got.len(), chunk.len());
            assert!(got.iter().all(|b| *b == 0xCD));
        }
    }

    #[test]
    fn concurrent_writers_and_readers_hold_read_your_writes() {
        // The librarian serializes ops without a shared mutex; each thread's own write-then-read must still see its write (the sync wrapper's durable-on-return makes this ordering, not luck). Four threads hammer disjoint keys around a fat value that keeps the librarian busy.
        isolate();
        let store = std::sync::Arc::new(FlatStorage::new(APP, [0x44; 32], [5u8; 32]).unwrap());
        let fat = vec![0xAB_u8; 512 * 1024];
        let handles: Vec<_> = (0u8..4)
            .map(|t| {
                let store = std::sync::Arc::clone(&store);
                let fat = fat.clone();
                std::thread::spawn(move || {
                    for i in 0u8..8 {
                        let addr = [t * 64 + i; 32];
                        let value = if i % 2 == 0 { fat.clone() } else { vec![t, i] };
                        store.write_addr(&addr, &value).unwrap();
                        assert_eq!(store.read_addr(&addr).unwrap().as_deref(), Some(&value[..]));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    }

    #[test]
    fn device_vault_scopes_and_identity_gate() {
        isolate();
        let dev = [0x66u8; 32];
        {
            let v = FlatStorage::open_device_shared(APP, dev).unwrap();
            // Device scope works from first launch, before any identity exists.
            v.write_device("binding", b"party-id-bytes").unwrap();
            assert_eq!(v.read_device("binding").unwrap().as_deref(), Some(&b"party-id-bytes"[..]));
            // Identity scope is GATED until attest — a pre-identity WRITE refuses instead of silently mis-keying; a pre-identity read of an ABSENT key is just absent (no key derivation happens until a value exists).
            assert!(v.write("contacts", b"x").is_err());
            assert!(v.read("contacts").unwrap().is_none());
            // Attest: identity lands, identity scope opens, a DIFFERENT identity is refused (D2).
            v.set_identity([0x77u8; 32]).unwrap();
            v.write("contacts", b"alice").unwrap();
            assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"alice"[..]));
            assert!(v.set_identity([0x78u8; 32]).is_err());
            assert_eq!(v.vault_seed(), [0x77u8; 32]);
        }
        // Reopen: same file (device-named), device entries persist, identity entries readable again after set_identity.
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        assert_eq!(v.read_device("binding").unwrap().as_deref(), Some(&b"party-id-bytes"[..]));
        v.set_identity([0x77u8; 32]).unwrap();
        assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"alice"[..]));
        // The two scopes never collide even on an identical key string.
        v.write_device("contacts", b"device-side").unwrap();
        assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"alice"[..]));
        assert_eq!(v.read_device("contacts").unwrap().as_deref(), Some(&b"device-side"[..]));
    }

    /// A retired engine fails loud: every holder of the old `Arc` errs on read and write, the cached values included, and the identity is gone.
    #[test]
    fn retired_vault_errors_on_use() {
        isolate();
        let dev = [0x91u8; 32];
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        v.set_identity([0x92u8; 32]).unwrap();
        v.write_device("binding", b"bound").unwrap();
        v.write("contacts", b"alice").unwrap();
        // Both values sit in the read cache now, so a retire that left the cache serving would show here.
        assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"alice"[..]));
        let stale = v.clone();
        v.retire();
        v.retire();
        assert!(stale.is_retired());
        assert_eq!(stale.identity(), None);
        assert!(stale.read_device("binding").is_err());
        assert!(stale.read("contacts").is_err());
        assert!(stale.read_addr_batch(&[stale.entry_addr("contacts")]).is_err());
        assert!(stale.write_device("binding", b"again").is_err());
        assert!(stale.write("contacts", b"bob").is_err());
        assert!(stale.delete_device("binding").is_err());
        assert!(stale.set_identity([0x92u8; 32]).is_ok(), "set_identity itself is unchanged; the engine behind it still refuses every op");
        assert!(stale.read("contacts").is_err());
        discard_device_vault(APP, &dev).unwrap();
    }

    /// A held walk: the reopened vault reads at once with its walk not begun, a put lands before the walk (manifestus `puts_early`) and is read back, and the edge after is heard without harm.
    /// The put made before the walk is still there at the next open, and a put made before that open's walk lands beside it.
    /// The hold is the process's, so every vault another test opens after this one is held too: its puts go before the walk the same way, which is the path under test.
    #[test]
    fn a_held_walk_serves_reads_and_takes_puts_before_it() {
        isolate();
        let dev = [0xA7u8; 32];
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        v.set_identity([0xA8u8; 32]).unwrap();
        v.write("contacts", b"alice").unwrap();
        v.write_device("binding", b"bound").unwrap();
        drop(v);
        hold_walks();
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        v.set_identity([0xA8u8; 32]).unwrap();
        assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"alice"[..]));
        assert_eq!(v.read_device("binding").unwrap().as_deref(), Some(&b"bound"[..]));
        v.write("contacts", b"bob").unwrap();
        assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"bob"[..]));
        v.walk();
        v.write("state", b"after the edge").unwrap();
        assert_eq!(v.read("state").unwrap().as_deref(), Some(&b"after the edge"[..]));
        drop(v);
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        v.set_identity([0xA8u8; 32]).unwrap();
        v.write("early", b"before this open's walk").unwrap();
        assert_eq!(v.read("early").unwrap().as_deref(), Some(&b"before this open's walk"[..]));
        v.walk();
        assert_eq!(v.read("contacts").unwrap().as_deref(), Some(&b"bob"[..]));
        assert_eq!(v.read("state").unwrap().as_deref(), Some(&b"after the edge"[..]));
        v.write("late", b"after it").unwrap();
        assert_eq!(v.read("early").unwrap().as_deref(), Some(&b"before this open's walk"[..]));
        v.retire();
        discard_device_vault(APP, &dev).unwrap();
    }

    /// The Android unbind bug in one process: without a retire, the open after a wipe hands back the old engine and refuses the next identity; with retire then discard, the next open is a fresh, empty vault that takes the new identity, and the stale handle still errs.
    #[test]
    fn wipe_then_new_identity_opens_in_one_process() {
        isolate();
        let dev = [0x93u8; 32];
        let old = FlatStorage::open_device_shared(APP, dev).unwrap();
        old.set_identity([0x94u8; 32]).unwrap();
        old.write_device("binding", b"bound").unwrap();
        old.write("contacts", b"alice").unwrap();
        // The bug: the registry serves the live engine, which still carries the old identity.
        let same = FlatStorage::open_device_shared(APP, dev).unwrap();
        assert!(Arc::ptr_eq(&old, &same));
        assert!(same.set_identity([0x95u8; 32]).is_err());
        drop(same);
        // The wipe: retire first, then discard the files thru kete.
        old.retire();
        discard_device_vault(APP, &dev).unwrap();
        assert!(!device_vault_present(APP, &dev));
        let fresh = FlatStorage::open_device_shared(APP, dev).unwrap();
        assert!(!Arc::ptr_eq(&old, &fresh));
        fresh.set_identity([0x95u8; 32]).unwrap();
        assert_eq!(fresh.read_device("binding").unwrap(), None);
        assert_eq!(fresh.read("contacts").unwrap(), None);
        fresh.write("contacts", b"carol").unwrap();
        assert_eq!(fresh.read("contacts").unwrap().as_deref(), Some(&b"carol"[..]));
        assert!(old.read("contacts").is_err());
        assert!(old.write("contacts", b"x").is_err());
        drop(fresh);
        discard_device_vault(APP, &dev).unwrap();
    }

    /// A batch of device-scope deletes removes every key it names, leaves the rest, takes absent keys in stride, and holds across a reopen.
    #[test]
    fn device_batch_delete() {
        isolate();
        let dev = [0x5au8; 32];
        {
            let v = FlatStorage::open_device_shared(APP, dev).unwrap();
            for i in 0..40 {
                v.write_device(&format!("cell {i}"), &[i as u8; 300]).unwrap();
            }
            let gone: Vec<String> = (0..30).map(|i| format!("cell {i}")).chain(["never written".to_string()]).collect();
            v.delete_device_batch(&gone).unwrap();
            assert!(v.read_device("cell 0").unwrap().is_none());
            assert_eq!(v.read_device("cell 35").unwrap().as_deref(), Some(&[35u8; 300][..]));
        }
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        assert!((0..30).all(|i| v.read_device(&format!("cell {i}")).unwrap().is_none()));
        assert!((30..40).all(|i| v.read_device(&format!("cell {i}")).unwrap().is_some()));
    }

    /// Bulk values round-trip, hold across a reopen, replace a cached value without leaving it stale, and stay out of the read cache; a batch of ordinary device writes reads back too.
    #[test]
    fn device_bulk_and_batch_writes() {
        isolate();
        let dev = [0x6bu8; 32];
        {
            let v = FlatStorage::open_device_shared(APP, dev).unwrap();
            v.write_device("setting", b"old").unwrap();
            v.write_device_batch(&[("a".to_string(), vec![1; 50]), ("b".to_string(), vec![2; 50])]).unwrap();
            let cells: Vec<(String, Vec<u8>)> = (0..20).map(|i| (format!("cell {i}"), vec![i as u8; 9000])).chain([("setting".to_string(), b"new".to_vec())]).collect();
            v.write_device_bulk(&cells).unwrap();
            assert_eq!(v.read_device("setting").unwrap().as_deref(), Some(&b"new"[..]), "a bulk write leaves no stale cached value");
            assert_eq!(v.read_device_bulk("cell 7").unwrap().as_deref(), Some(&[7u8; 9000][..]));
            assert_eq!(v.read_device("b").unwrap().as_deref(), Some(&[2u8; 50][..]));
            let cached: usize = v.read_cache.lock().unwrap().held();
            assert!(cached < 9000, "bulk values are not cached ({cached} bytes held)");
        }
        let v = FlatStorage::open_device_shared(APP, dev).unwrap();
        assert!((0..20).all(|i| v.read_device_bulk(&format!("cell {i}")).unwrap().as_deref() == Some(&[i as u8; 9000][..])));
        assert_eq!(v.read_device("a").unwrap().as_deref(), Some(&[1u8; 50][..]));
    }

    /// Every live address reads back as its device-scope value, and a batch delete by address removes exactly those.
    #[test]
    fn device_values_by_address() {
        isolate();
        let v = FlatStorage::open_device_shared(APP, [0x4du8; 32]).unwrap();
        for i in 0..12 {
            v.write_device(&format!("entry {i}"), &[i as u8; 50]).unwrap();
        }
        let addrs = v.live_addrs().unwrap();
        assert_eq!(addrs.len(), 12);
        let mut seen: Vec<u8> = addrs.iter().map(|a| v.read_device_addr(a).unwrap().unwrap()[0]).collect();
        seen.sort();
        assert_eq!(seen, (0..12).collect::<Vec<u8>>());
        let odd: Vec<[u8; 32]> = addrs.iter().copied().filter(|a| v.read_device_addr(a).unwrap().unwrap()[0] % 2 == 1).collect();
        v.delete_addr_batch(&odd).unwrap();
        assert_eq!(v.live_addrs().unwrap().len(), 6);
        assert!(v.read_device("entry 3").unwrap().is_none());
        assert!(v.read_device("entry 4").unwrap().is_some());
    }

    #[test]
    fn plaintext_round_trip() {
        isolate();
        let store = FlatStorage::new_plaintext(APP, [0x33; 32], [4u8; 32]).unwrap();
        store.write("k", b"in the clear").unwrap();
        assert_eq!(store.read("k").unwrap().as_deref(), Some(&b"in the clear"[..]));
        store.delete("k").unwrap();
        assert!(store.read("k").unwrap().is_none());
    }

    /// A test address from a counter: its BLAKE3, never a decimal string key.
    fn addr_of(n: u64) -> [u8; 32] {
        *blake3::hash(&n.to_le_bytes()).as_bytes()
    }

    /// A value of its own for each address, a few hundred bytes as a message row is.
    fn value_of(addr: &[u8; 32]) -> Vec<u8> {
        let len = (1 << 8) + addr[0] as usize;
        addr.iter().cycle().take(len).copied().collect()
    }

    /// What a loop of read_addr answers, for comparing a batch against.
    fn read_loop(store: &FlatStorage, addrs: &[[u8; 32]]) -> Vec<Option<Vec<u8>>> {
        addrs.iter().map(|a| store.read_addr(a).unwrap()).collect()
    }

    /// read_addr_batch is a loop of read_addr: present, absent, mixed, repeated and empty lists, cold from disk (a fresh open, nothing cached) and again warm from the read cache, sealed and plaintext.
    #[test]
    fn read_addr_batch_equals_a_loop_of_read_addr() {
        isolate();
        let present: Vec<[u8; 32]> = (0..1 << 6).map(addr_of).collect();
        let absent: Vec<[u8; 32]> = ((1 << 6)..(1 << 7)).map(addr_of).collect();
        let deleted = addr_of(1 << 8);
        // Mixed: present and absent interleaved, a deleted one, and an address asked twice.
        let mut mixed: Vec<[u8; 32]> = present.iter().zip(&absent).flat_map(|(p, a)| [*p, *a]).collect();
        mixed.push(deleted);
        mixed.push(*present.last().unwrap());
        for (seed, plaintext) in [([0x5Au8; 32], false), ([0x5Bu8; 32], true)] {
            let secret = [0x5Cu8; 32];
            let open = || if plaintext { FlatStorage::new_plaintext(APP, seed, secret) } else { FlatStorage::new(APP, seed, secret) };
            {
                let store = open().unwrap();
                let mut items: Vec<([u8; 32], Option<Vec<u8>>)> = present.iter().map(|a| (*a, Some(value_of(a)))).collect();
                items.push((deleted, Some(b"gone soon".to_vec())));
                store.apply_addr_batch(items).unwrap();
                store.delete_addr(&deleted).unwrap();
            }
            let store = open().unwrap();
            for list in [&present[..], &absent[..], &mixed[..], &[][..]] {
                // Cold first: the batch goes through the librarian's GetMany; the loop after it is then served from what the batch cached.
                let batch = store.read_addr_batch(list).unwrap();
                assert_eq!(batch.len(), list.len());
                assert_eq!(batch, read_loop(&store, list));
                for (a, got) in list.iter().zip(&batch) {
                    let want = present.contains(a).then(|| value_of(a));
                    assert_eq!(got, &want, "the batch answers each address with its own value or None");
                }
                // Warm: every address now in the read cache, the batch answers without the librarian and still matches.
                assert_eq!(store.read_addr_batch(list).unwrap(), batch);
            }
            // A batch read after a write in the same session sees the write (read-your-own-writes, as read_addr).
            store.write_addr(&absent[0], b"written late").unwrap();
            assert_eq!(store.read_addr_batch(&absent[..2]).unwrap(), vec![Some(b"written late".to_vec()), None]);
        }
    }

    /// A batch errs where read_addr errs: a value that does not open under this vault's key (here a device-scope value read as an identity one) fails the batch, as it fails the read.
    #[test]
    fn read_addr_batch_errs_as_read_addr_does() {
        isolate();
        let store = FlatStorage::new(APP, [0x5Du8; 32], [0x5Eu8; 32]).unwrap();
        store.write_device("device thing", b"sealed under the device key").unwrap();
        let wrong = store.derive_device_entry_key("device thing");
        let fine = addr_of(1 << 9);
        store.write_addr(&fine, b"fine").unwrap();
        assert!(store.read_addr(&wrong).is_err());
        assert!(store.read_addr_batch(&[fine, wrong]).is_err());
        assert_eq!(store.read_addr_batch(&[fine]).unwrap(), vec![Some(b"fine".to_vec())]);
    }

    /// THE MEASUREMENT (2026-11-20): Photon's launch read 2340 message rows one read_addr each, ~0.2 ms a read on a desktop.
    /// A vault of 2340 rows of a few hundred bytes, written a page at a time beside a catalog value rewritten each page, then read cold (a fresh open, the read cache empty, as at launch) by a loop of read_addr and by read_addr_batch in pages of 128, each on a settled walk and on one still walking.
    /// Run: `TMPDIR=<a dir on the build disk> cargo test --release -- --ignored --nocapture read_batch_timing`.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn read_batch_timing() {
        isolate();
        // Photon's row count at launch on the desktop, 2026-11-20 (a measured figure, not a knob).
        const ROWS: u64 = 2340;
        const PAGE: usize = 1 << 7;
        let (seed, secret) = ([0x6Au8; 32], [0x6Bu8; 32]);
        let addrs: Vec<[u8; 32]> = (0..ROWS).map(addr_of).collect();
        let catalog = addr_of(u64::MAX);
        {
            let store = FlatStorage::new(APP, seed, secret).unwrap();
            let t = std::time::Instant::now();
            for page in addrs.chunks(1 << 4) {
                let mut items: Vec<([u8; 32], Option<Vec<u8>>)> = page.iter().map(|a| (*a, Some(value_of(a)))).collect();
                items.push((catalog, Some(page.concat())));
                store.apply_addr_batch(items).unwrap();
            }
            eprintln!("built {} rows in {} ms", ROWS, t.elapsed().as_millis());
        }
        let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
        // One cold read of every row: a fresh open (the read cache empty, as at launch), its walk finished first or left to run, then the rows by a loop of read_addr or by pages.
        let cold = |settled: bool, batch: bool| {
            let store = FlatStorage::new(APP, seed, secret).unwrap();
            if settled {
                store.vault_stats().unwrap();
            }
            let t = std::time::Instant::now();
            let rows: Vec<Option<Vec<u8>>> = if batch {
                addrs.chunks(PAGE).flat_map(|page| store.read_addr_batch(page).unwrap()).collect()
            } else {
                read_loop(&store, &addrs)
            };
            (ms(t.elapsed()), rows)
        };
        let median = |mut v: Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() >> 1]
        };
        for settled in [true, false] {
            let (mut ones, mut manys) = (Vec::new(), Vec::new());
            // Each round alternates which goes first, so neither always meets the device's state the other left.
            for round in 0..1 << 3 {
                let first_batch = round & 1 == 1;
                let (a, rows_a) = cold(settled, first_batch);
                let (b, rows_b) = cold(settled, !first_batch);
                assert_eq!(rows_a, rows_b);
                let (one, many) = if first_batch { (b, a) } else { (a, b) };
                eprintln!("walk {} round {round}: read_addr {one:.1} ms, read_addr_batch {many:.1} ms", if settled { "settled" } else { "running" });
                ones.push(one);
                manys.push(many);
            }
            let (one, many) = (median(ones), median(manys));
            eprintln!(
                "walk {}, median of {}: {} read_addr {:.1} ms ({:.1} us each); read_addr_batch in pages of {PAGE} {:.1} ms ({:.1} us a row); {:.2}x",
                if settled { "settled" } else { "running" },
                1 << 3,
                ROWS,
                one,
                one * 1e3 / ROWS as f64,
                many,
                many * 1e3 / ROWS as f64,
                one / many
            );
        }
    }
}

#[cfg(test)]
mod read_cache_tests {
    use super::ReadCache;

    const X: [u8; 32] = [0x11; 32];
    const Y: [u8; 32] = [0x22; 32];
    const Z: [u8; 32] = [0x33; 32];

    /// LIB-16 (1), the auditor's interleaving: a reader misses, a writer caches a newer value and posts its Put, the librarian answers the reader's older Get first, and the reader's fill must not overwrite the newer value.
    #[test]
    fn a_fill_never_overwrites_a_later_put() {
        let mut c = ReadCache::new();
        let (miss, posted) = (c.lookup(&X), c.generation());
        assert!(miss.is_none());
        c.put(X, Some(b"new".to_vec()));
        c.fill(X, Some(b"old".to_vec()), posted);
        assert_eq!(c.lookup(&X), Some(Some(b"new".to_vec())));
        // The same race against an absence marker (a delete).
        let posted = c.generation();
        c.put(X, None);
        c.fill(X, Some(b"old".to_vec()), posted);
        assert_eq!(c.lookup(&X), Some(None));
        // A fill with nothing newer lands, and a put after it wins.
        let posted = c.generation();
        c.fill(Y, Some(b"fetched".to_vec()), posted);
        assert_eq!(c.lookup(&Y), Some(Some(b"fetched".to_vec())));
        c.put(Y, Some(b"written".to_vec()));
        assert_eq!(c.lookup(&Y), Some(Some(b"written".to_vec())));
    }

    /// LIB-16 (2): a removed entry leaves no stamp, so every fill looked up before the removal is refused — a failed commit's rollback, a bulk write's drop, a cap clear.
    #[test]
    fn a_drop_or_clear_refuses_older_fills() {
        let mut c = ReadCache::new();
        c.put(X, Some(b"new".to_vec()));
        let posted = c.generation();
        c.remove(&X);
        assert!(c.lookup(&X).is_none());
        c.fill(X, Some(b"old".to_vec()), posted);
        assert!(c.lookup(&X).is_none(), "a fill looked up before the drop must not land");
        let posted = c.generation();
        c.fill(X, Some(b"fresh".to_vec()), posted);
        assert_eq!(c.lookup(&X), Some(Some(b"fresh".to_vec())));
        let posted = c.generation();
        c.clear();
        c.fill(Y, Some(b"old".to_vec()), posted);
        assert!(c.lookup(&Y).is_none());
    }

    /// LIB-16 (3): the cap holds for the incoming entry too, and `held` tracks replace, drop and clear exactly without a rescan.
    #[test]
    fn the_cap_holds_and_held_stays_exact() {
        let mut c = ReadCache::new();
        c.put(X, Some(vec![0u8; 10]));
        assert_eq!(c.held(), 10);
        c.put(X, Some(vec![0u8; 4]));
        assert_eq!(c.held(), 4);
        c.put(Y, None);
        assert_eq!(c.held(), 4);
        c.put(Y, Some(vec![0u8; ReadCache::CAP_BYTES + 1]));
        assert!(c.lookup(&Y).is_none(), "a value past the cap is not cached, and no older entry stays");
        assert_eq!(c.held(), 4);
        let posted = c.generation();
        c.fill(Y, Some(vec![0u8; ReadCache::CAP_BYTES + 1]), posted);
        assert!(c.lookup(&Y).is_none());
        c.put(Y, Some(vec![0u8; ReadCache::CAP_BYTES - 4]));
        assert_eq!(c.held(), ReadCache::CAP_BYTES);
        c.put(Z, Some(vec![1u8]));
        assert_eq!(c.held(), 1, "past the cap the cache clears and holds only the newcomer");
        assert!(c.lookup(&X).is_none());
        assert_eq!(c.lookup(&Z), Some(Some(vec![1u8])));
        c.remove(&Z);
        assert_eq!(c.held(), 0);
    }
}
