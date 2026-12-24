// Offline packaging only. Keep the final argument as the single product version.
use std::path::PathBuf;
use unpm_build::{LinuxPackage, Manager, Package};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let stage = PathBuf::from(args.next().ok_or("missing stage")?);
    let out = PathBuf::from(args.next().ok_or("missing output")?);
    let platform = args.next().ok_or("missing platform")?;
    let remaining: Vec<_> = args.collect();
    let artifact =
        match (platform.to_str(), remaining.as_slice()) {
            (Some("windows"), [exe, digest, manager_version, version]) => Package {
                id: "un-agent-link",
                repository: "usagi/un-agent-link",
                target: "x86_64-pc-windows-msvc",
                version: version.to_str().ok_or("invalid version")?.parse()?,
                files: &[
                    "un-agent-link.exe",
                    "LICENSE",
                    "README.md",
                    "THIRD_PARTY_NOTICES.md",
                ],
                manager: Manager {
                    exe: std::path::Path::new(exe),
                    version: manager_version
                        .to_str()
                        .ok_or("invalid UNPM version")?
                        .parse()?,
                    sha256: digest.to_str().ok_or("invalid UNPM SHA-256")?,
                },
            }
            .build(&stage, &out)?,
            (Some("linux"), [version]) => {
                let package = LinuxPackage {
                    id: "un-agent-link",
                    version: version.to_str().ok_or("invalid version")?.parse()?,
                    files: &[
                        "un-agent-link",
                        "LICENSE",
                        "README.md",
                        "THIRD_PARTY_NOTICES.md",
                    ],
                    executables: &["un-agent-link"],
                };
                let artifact = package.build(&stage, &out)?;
                package.verify(&artifact.path)?;
                artifact
            }
            _ => return Err(
                "expected stage output platform [manager sha256 manager-version] product-version"
                    .into(),
            ),
        };
    println!("{}  {}", artifact.sha256, artifact.path.display());
    Ok(())
}
