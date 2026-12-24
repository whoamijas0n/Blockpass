use rand::{rngs::OsRng, RngCore};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardeningReport {
    pub dumpable_disabled: bool,
    pub core_limit_zero: bool,
    pub mlock_supported: bool,
}

/// Applies Linux process hardening: disables ptrace/core-dumpability and sets RLIMIT_CORE=0.
pub fn apply_process_hardening() -> HardeningReport {
    let dumpable_disabled = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0 };

    let zero_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let core_limit_zero = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_limit) == 0 };

    let mut probe = Box::new([0u8; 32]);
    let mlock_supported = mlock_slice(&mut *probe);
    if mlock_supported {
        munlock_slice(&mut *probe);
    }

    HardeningReport {
        dumpable_disabled,
        core_limit_zero,
        mlock_supported,
    }
}

pub fn mlock_slice(buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    unsafe { libc::mlock(buf.as_ptr() as *const libc::c_void, buf.len()) == 0 }
}

pub fn munlock_slice(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    unsafe {
        let _ = libc::munlock(buf.as_ptr() as *const libc::c_void, buf.len());
    }
}

/// Best-effort secure file wipe: refuses symlinks, overwrites with CSPRNG + zeros + fsync, then unlinks.
pub fn secure_wipe_file(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if meta.file_type().is_symlink() {
        // Never follow symlinks when wiping; only unlink the symlink itself if asked.
        return fs::remove_file(path);
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no es un archivo regular",
        ));
    }

    let len = meta.len();
    if let Ok(mut file) = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        if len > 0 {
            let mut chunk = [0u8; 4096];
            // Pass 1: random bytes
            let mut remaining = len;
            let _ = file.seek(SeekFrom::Start(0));
            while remaining > 0 {
                let to_write = (remaining as usize).min(chunk.len());
                OsRng.fill_bytes(&mut chunk[..to_write]);
                if file.write_all(&chunk[..to_write]).is_err() {
                    break;
                }
                remaining -= to_write as u64;
            }
            let _ = file.sync_all();

            // Pass 2: zeros
            chunk.fill(0);
            let mut remaining = len;
            let _ = file.seek(SeekFrom::Start(0));
            while remaining > 0 {
                let to_write = (remaining as usize).min(chunk.len());
                if file.write_all(&chunk[..to_write]).is_err() {
                    break;
                }
                remaining -= to_write as u64;
            }
            let _ = file.set_len(0);
            let _ = file.sync_all();
        }
    }

    fs::remove_file(path)?;
    if let Some(parent) = path.parent() {
        let _ = sync_dir(parent);
    }
    Ok(())
}

pub fn sync_dir(dir: &Path) -> io::Result<()> {
    let d = File::open(dir)?;
    d.sync_all()
}
