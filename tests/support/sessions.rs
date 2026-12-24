use serde_json::{Map, Value};
use std::{fs, path::Path, process::Command};

pub fn enroll(dir: &Path, files: &[&str]) {
    let mut keys = Map::new();
    for config in files {
        let out = Command::new(env!("CARGO_BIN_EXE_un-agent-link"))
            .current_dir(dir)
            .args(["--config", config, "session-keygen"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        keys.extend(serde_json::from_slice::<Map<String, Value>>(&out.stdout).unwrap());
    }
    registry(
        dir.join("authorized.json"),
        serde_json::to_vec(&keys).unwrap(),
    )
    .unwrap();
}

pub fn registry(path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?
        .write_all(data.as_ref())
}
