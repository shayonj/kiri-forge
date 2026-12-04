//! Names and folders a build makes for itself at run time: random, made
//! exclusively (never an existing entry taken over), readable by the
//! engine's user alone, and under a folder the caller gives (the build's
//! work folder), never the system's shared temp folder.

use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// `bytes` random bytes as hex: from the system's random source, else
/// from the keys std seeds its hash maps with (taken from the system too).
pub(crate) fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    if fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        use std::hash::{BuildHasher as _, Hasher as _};
        for (i, chunk) in b.chunks_mut(8).enumerate() {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_usize(i);
            let v = h.finish().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A new folder `<prefix>-<random>` in `base`, mode 0700, made with
/// `mkdir` alone: an entry already at that name fails it.
pub(crate) fn dir(base: &Path, prefix: &str) -> io::Result<PathBuf> {
    let p = base.join(format!("{prefix}-{}", random_hex(16)));
    fs::DirBuilder::new().mode(0o700).create(&p)?;
    Ok(p)
}

/// A new file `<prefix>-<random>` in `base`, mode 0600, created
/// exclusively; removed when the returned guard goes.
pub(crate) fn file(base: &Path, prefix: &str) -> io::Result<(Spool, fs::File)> {
    let p = base.join(format!("{prefix}-{}", random_hex(16)));
    let f = fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&p)?;
    Ok((Spool(p), f))
}

/// A spool file, removed on drop.
#[derive(Debug)]
pub(crate) struct Spool(PathBuf);

impl Spool {
    #[cfg(any(feature = "bundled", test))]
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("kiri-forge-secret-test-{tag}-{}", random_hex(8)));
        fs::create_dir(&p).unwrap();
        p
    }

    #[test]
    fn names_are_random_and_folders_private() {
        assert_ne!(random_hex(16), random_hex(16));
        assert_eq!(random_hex(16).len(), 32);
        let b = base("dir");
        let d = dir(&b, "x").unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        let (s, _f) = file(&b, "y").unwrap();
        assert_eq!(fs::metadata(s.path()).unwrap().permissions().mode() & 0o777, 0o600);
        let p = s.path().to_path_buf();
        drop(s);
        assert!(!p.exists());
        fs::remove_dir_all(&b).unwrap();
    }
}
