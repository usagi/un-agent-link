use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=assets/un-agent-link.ico");
    println!("cargo:rerun-if-changed=assets/un-agent-link-tray.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let rc = out.join("icon.rc");
    std::fs::write(
        &rc,
        "1 ICON \"assets/un-agent-link.ico\"\n2 ICON \"assets/un-agent-link-tray.ico\"\n",
    )
    .unwrap();
    let msvc = env::var("CARGO_CFG_TARGET_ENV").unwrap() == "msvc";
    let target = env::var("TARGET").unwrap();
    let artifact = out.join(if msvc { "icon.res" } else { "icon.o" });
    let status = if msvc {
        // Include the Windows SDK tools when building outside a developer shell.
        let mut cmd = Command::new("rc.exe");
        if let Some(cl) = cc::windows_registry::find_tool(&target, "cl.exe") {
            cmd.envs(cl.get_envs());
        }
        cmd.args(["/nologo", "/fo"])
            .arg(&artifact)
            .arg(&rc)
            .status()
    } else {
        let prefix = target.split('-').next().unwrap();
        Command::new(format!("{prefix}-w64-mingw32-windres"))
            .args(["-I", ".", "-O", "coff", "-i"])
            .arg(&rc)
            .arg("-o")
            .arg(&artifact)
            .status()
    };
    assert!(
        status
            .expect("Windows icon resource compiler required")
            .success(),
        "failed to compile application icon"
    );
    println!(
        "cargo:rustc-link-arg-bin=un-agent-link={}",
        artifact.display()
    );
}
