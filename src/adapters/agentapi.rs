//! Resolve only the configured local language server (or sibling version under the same root).
//! Its token stays local.
use serde_json::Value;
use std::{
    ffi::OsStr,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

fn server_filename() -> &'static str {
    if cfg!(windows) {
        "language_server.exe"
    } else {
        "language_server"
    }
}

fn is_version_dir_name(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| s.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

fn filename_matches(actual: &Path, expected: &str) -> bool {
    let Some(name) = actual.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case(expected)
    } else {
        name == expected
    }
}

#[cfg(unix)]
fn same_owner_not_group_world_writable(path: &Path, expected_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).is_ok_and(|meta| meta.uid() == expected_uid && meta.mode() & 0o022 == 0)
}

#[cfg(unix)]
fn matches_owner_policy(actual: &Path, root: &Path, nested: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(root_meta) = fs::metadata(root) else {
        return false;
    };
    let uid = root_meta.uid();
    if root_meta.mode() & 0o022 != 0 || !same_owner_not_group_world_writable(actual, uid) {
        return false;
    }
    if nested
        && let Some(ver_dir) = actual.parent()
        && !same_owner_not_group_world_writable(ver_dir, uid)
    {
        return false;
    }
    true
}

#[cfg(not(unix))]
fn matches_owner_policy(_actual: &Path, _root: &Path, _nested: bool) -> bool {
    true
}

pub(crate) fn matches_server(actual: &Path, configured: &Path) -> bool {
    if actual == configured {
        return true;
    }
    let expected = server_filename();
    if !filename_matches(actual, expected) {
        return false;
    }
    if configured.is_dir() {
        let Ok(root) = configured.canonicalize() else {
            return false;
        };
        if actual.parent() == Some(root.as_path()) {
            return matches_owner_policy(actual, &root, false);
        }
        if actual.parent().and_then(Path::parent) == Some(root.as_path())
            && actual
                .parent()
                .and_then(Path::file_name)
                .is_some_and(is_version_dir_name)
        {
            return matches_owner_policy(actual, &root, true);
        }
        return false;
    }
    if !filename_matches(configured, expected) {
        return false;
    }
    let Some(cfg_ver_dir) = configured.parent() else {
        return false;
    };
    if !cfg_ver_dir.file_name().is_some_and(is_version_dir_name) {
        return false;
    }
    let Some(root_raw) = cfg_ver_dir.parent() else {
        return false;
    };
    let Ok(root) = root_raw.canonicalize() else {
        return false;
    };
    if actual.parent().and_then(Path::parent) == Some(root.as_path())
        && actual
            .parent()
            .and_then(Path::file_name)
            .is_some_and(is_version_dir_name)
    {
        return matches_owner_policy(actual, &root, true);
    }
    false
}

#[cfg(target_os = "linux")]
fn image(pid: u32) -> Option<PathBuf> {
    fs::canonicalize(format!("/proc/{pid}/exe")).ok()
}
#[cfg(windows)]
pub(crate) fn image(pid: u32) -> Option<PathBuf> {
    use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::*};
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    // SAFETY: limited query access only. The OS writes at most len UTF-16 units.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len);
        CloseHandle(process);
        if ok == 0 {
            return None;
        }
    }
    fs::canonicalize(String::from_utf16(&buffer[..len as usize]).ok()?).ok()
}
#[cfg(not(any(target_os = "linux", windows)))]
fn image(_: u32) -> Option<PathBuf> {
    None
}

pub(crate) fn endpoint(home: &Path, server: &Path) -> Option<(String, String, PathBuf)> {
    let dir = home.join("daemon");
    if dir.is_symlink() || !dir.canonicalize().ok()?.starts_with(home) {
        return None;
    }
    let mut found = None;
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if !entry.file_type().ok()?.is_file()
            || entry.path().extension().is_none_or(|ext| ext != "json")
        {
            continue;
        }
        let mut data = Vec::new();
        fs::File::open(entry.path())
            .ok()?
            .take(65537)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() > 65536 {
            return None;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&data) else {
            continue;
        };
        let Some(pid) = v["pid"].as_u64().and_then(|p| u32::try_from(p).ok()) else {
            continue;
        };
        let Some(actual) = image(pid) else {
            continue;
        };
        if !matches_server(&actual, server) {
            continue;
        }
        let port = u16::try_from(v["httpPort"].as_u64()?).ok()?;
        let token = v["csrfToken"].as_str()?;
        if found.is_some() || port == 0 || token.is_empty() || token.chars().any(char::is_control) {
            return None;
        }
        found = Some((format!("127.0.0.1:{port}"), token.to_owned(), actual));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_server_accepts_exact_dir_root_and_version_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_root = tmp.path().join("bin");
        let v1_dir = bin_root.join("2.42.0-x64");
        let v2_dir = bin_root.join("2.43.0-x64");
        let non_ver_dir = bin_root.join("tools");
        let other_root = tmp.path().join("other").join("2.43.0-x64");
        let deep_dir = bin_root.join("2.43.0-x64").join("sub");
        for d in [&v1_dir, &v2_dir, &non_ver_dir, &other_root, &deep_dir] {
            fs::create_dir_all(d).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [
                &bin_root,
                &v1_dir,
                &v2_dir,
                &non_ver_dir,
                other_root.parent().unwrap(),
                &other_root,
                &deep_dir,
            ] {
                fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        let exe_name = server_filename();
        let v1_exe = v1_dir.join(exe_name);
        let v2_exe = v2_dir.join(exe_name);
        let bad_name = v2_dir.join("other_binary");
        let non_ver_exe = non_ver_dir.join(exe_name);
        let other_exe = other_root.join(exe_name);
        let deep_exe = deep_dir.join(exe_name);
        for f in [
            &v1_exe,
            &v2_exe,
            &bad_name,
            &non_ver_exe,
            &other_exe,
            &deep_exe,
        ] {
            fs::write(f, b"stub").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let v1_exe = v1_exe.canonicalize().unwrap();
        let v2_exe = v2_exe.canonicalize().unwrap();
        let bad_name = bad_name.canonicalize().unwrap();
        let non_ver_exe = non_ver_exe.canonicalize().unwrap();
        let other_exe = other_exe.canonicalize().unwrap();
        let deep_exe = deep_exe.canonicalize().unwrap();
        let bin_root = bin_root.canonicalize().unwrap();

        // Exact file match.
        assert!(matches_server(&v1_exe, &v1_exe));

        // Directory root mode.
        assert!(matches_server(&v2_exe, &bin_root));
        assert!(!matches_server(&bad_name, &bin_root));
        assert!(!matches_server(&non_ver_exe, &bin_root));
        assert!(!matches_server(&other_exe, &bin_root));
        assert!(!matches_server(&deep_exe, &bin_root));

        // Version-sibling file mode.
        assert!(matches_server(&v2_exe, &v1_exe));
        assert!(!matches_server(&bad_name, &v1_exe));
        assert!(!matches_server(&non_ver_exe, &v1_exe));
        assert!(!matches_server(&other_exe, &v1_exe));
        assert!(!matches_server(&deep_exe, &v1_exe));

        // Group/world-writable binaries are rejected on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&v2_exe, fs::Permissions::from_mode(0o775)).unwrap();
            assert!(!matches_server(&v2_exe, &bin_root));
            assert!(!matches_server(&v2_exe, &v1_exe));
        }
    }
}
