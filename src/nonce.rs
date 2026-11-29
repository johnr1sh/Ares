//! Durable, single-writer nonce allocation for the native UDP runtime.
//!
//! ChaCha20-Poly1305 requires nonce uniqueness for each key. The counter is
//! persisted and synced before a nonce is returned, so a crash can waste a
//! nonce but cannot cause the same counter to be issued again. Corrupt state
//! fails closed. A separate OS file lock prevents two processes from sharing a
//! peer's nonce journal concurrently.

use fs2::FileExt;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const RECORD_MAGIC: [u8; 4] = *b"ARSN";
const RECORD_LEN: usize = 20;

/// One process-exclusive, crash-safe nonce counter.
///
/// The journal stores one fixed-width record. Updating it in-place is
/// intentional: a torn write leaves an invalid record and startup fails
/// closed, rather than silently falling back to a possibly reused nonce.
pub struct PersistentNonceSequence {
    path: PathBuf,
    _lock_file: File,
    counter: u64,
}

impl PersistentNonceSequence {
    /// Create a zero-valued nonce journal for unit tests and one-time provisioning.
    /// Never use this to reset an existing session's nonce state.
    #[cfg(test)]
    pub fn initialize(path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        set_private_mode(&mut options);
        let mut file = options.open(path)?;
        let mut record = [0_u8; RECORD_LEN];
        record[..4].copy_from_slice(&RECORD_MAGIC);
        record[12..20].copy_from_slice(&(!0_u64).to_be_bytes());
        file.write_all(&record)?;
        file.sync_all()?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let lock_path = append_suffix(&path, ".lock");
        let mut lock_options = OpenOptions::new();
        lock_options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false);
        set_private_mode(&mut lock_options);
        let lock_file = lock_options.open(lock_path)?;
        lock_file.try_lock_exclusive().map_err(|error| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("nonce journal is already in use: {error}"),
            )
        })?;

        let counter = match File::open(&path) {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                if bytes.len() != RECORD_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "nonce journal has an invalid or torn record; refusing to reuse nonces",
                    ));
                }
                if bytes[..4] != RECORD_MAGIC {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "nonce journal magic is invalid; refusing to reuse nonces",
                    ));
                }
                let value = u64::from_be_bytes(
                    bytes[4..12]
                        .try_into()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad counter"))?,
                );
                let inverse = u64::from_be_bytes(
                    bytes[12..20]
                        .try_into()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad checksum"))?,
                );
                if inverse != !value {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "nonce journal integrity check failed; refusing to reuse nonces",
                    ));
                }
                value
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "nonce journal is missing; provision a new session instead of resetting nonce state",
                ));
            }
            Err(error) => return Err(error),
        };

        if counter != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "nonce journal was already used; provision a fresh session key, session ID, and nonce journal before restarting",
            ));
        }

        Ok(Self {
            path,
            _lock_file: lock_file,
            counter,
        })
    }

    /// Persist the next counter before returning its 96-bit nonce.
    pub fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        let next = self
            .counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("AEAD nonce counter exhausted"))?;

        let mut record = [0_u8; RECORD_LEN];
        record[..4].copy_from_slice(&RECORD_MAGIC);
        record[4..12].copy_from_slice(&next.to_be_bytes());
        record[12..20].copy_from_slice(&(!next).to_be_bytes());

        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        set_private_mode(&mut options);
        let mut file = options.open(&self.path)?;
        file.write_all(&record)?;
        file.sync_all()?;

        self.counter = next;

        let mut nonce = [0_u8; 12];
        nonce[4..].copy_from_slice(&next.to_be_bytes());
        Ok(nonce)
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

#[cfg(unix)]
fn set_private_mode(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn set_private_mode(_options: &mut OpenOptions) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_path() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ares-nonce-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn remove_files(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(append_suffix(path, ".lock"));
    }

    #[test]
    fn used_session_nonce_journal_refuses_process_restart() {
        let path = temp_path();
        PersistentNonceSequence::initialize(&path).unwrap();
        {
            let mut sequence = PersistentNonceSequence::open(&path).unwrap();
            let first = sequence.next_nonce().unwrap();
            assert_eq!(&first[4..], &1_u64.to_be_bytes());
        }
        assert_eq!(
            PersistentNonceSequence::open(&path).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        remove_files(&path);
    }

    #[test]
    fn concurrent_process_writer_is_rejected() {
        let path = temp_path();
        PersistentNonceSequence::initialize(&path).unwrap();
        let first = PersistentNonceSequence::open(&path).unwrap();
        assert!(PersistentNonceSequence::open(&path).is_err());
        drop(first);
        assert!(PersistentNonceSequence::open(&path).is_ok());
        remove_files(&path);
    }

    #[test]
    fn missing_journal_is_not_silently_reset() {
        let path = temp_path();
        assert_eq!(
            PersistentNonceSequence::open(&path).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        remove_files(&path);
    }

    #[test]
    fn corrupt_nonce_journal_fails_closed() {
        let path = temp_path();
        std::fs::write(&path, b"not a nonce journal").unwrap();
        assert_eq!(
            PersistentNonceSequence::open(&path).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        remove_files(&path);
    }
}
