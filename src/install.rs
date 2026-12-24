//! Startup gate shared by the daemon and clients.
use std::{env, fs, io};

/// Check before opening configuration, IPC, keys or databases. A dangling
/// symlink also counts as an interrupted transaction.
pub fn check_startup() -> io::Result<()> {
    let marker = env::current_exe()?.with_file_name(".unpm-transaction");
    match fs::symlink_metadata(marker) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other(
            "update incomplete or unreadable; recover with standalone UNPM before starting",
        )),
    }
}
