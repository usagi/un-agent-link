//! Application key protection and dynamic session lifecycle.
use super::{
    auth::{Control, challenge},
    request, socket,
};
#[cfg(target_os = "linux")]
use linux_keyutils::{KeyPermissions, KeyRing, KeyRingIdentifier};
use ring::{
    aead, pbkdf2,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    fs,
    io::{Read, Write},
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use std::{
    os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
    process::Command,
    time::Instant,
};
const VERSION: &[u8] = b"UALAPP01";
const ITERATIONS: u32 = 600_000;
#[cfg(target_os = "linux")]
const NO_RING: &str = "private Linux session keyring unavailable";
const INVALID: &str = "cannot unlock application key";

fn key_path(path: &Path) -> PathBuf {
    let mut file = path.as_os_str().to_owned();
    file.push(".app.key");
    file.into()
}

fn passphrase(pipe: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut password = Zeroizing::new(Vec::with_capacity(1025));
    if pipe {
        // Do not buffer any subsequent bytes intended for the child.
        #[cfg(windows)]
        let mut stdin = super::windows::input_pipe()?;
        #[cfg(target_os = "linux")]
        let mut stdin = std::fs::File::open("/dev/stdin").map_err(|_| "no password input")?;
        #[cfg(target_os = "linux")]
        if !stdin
            .metadata()
            .map_err(|_| "no password input")?
            .file_type()
            .is_fifo()
        {
            return Err("--passphrase-stdin requires a pipe".into());
        }
        let mut byte = [0];
        while password.len() <= 1024
            && stdin.read(&mut byte).map_err(|_| "password input failed")? != 0
        {
            if byte[0] == b'\n' {
                break;
            }
            password.push(byte[0]);
        }
        #[cfg(windows)]
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    } else {
        *password = rpassword::prompt_password("Application passphrase: ")
            .map_err(|_| "password input failed")?
            .into_bytes();
    }
    if !(16..=1024).contains(&password.len()) {
        return Err("passphrase must contain 16 to 1024 bytes".into());
    }
    Ok(password)
}

fn cipher(password: &[u8], salt: &[u8]) -> Result<aead::LessSafeKey, String> {
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ITERATIONS).unwrap(),
        salt,
        password,
        &mut *key,
    );
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, key.as_ref()).map_err(|_| INVALID)?,
    ))
}

fn aad(app: &str) -> aead::Aad<Vec<u8>> {
    aead::Aad::from([VERSION, app.as_bytes()].concat())
}

pub fn generate(path: &Path, app: &str, pipe: bool) -> Result<(), String> {
    let pass = passphrase(pipe)?;
    let salt = challenge().map_err(|_| "random source unavailable")?;
    let nonce: [u8; 12] = challenge().map_err(|_| "random source unavailable")?[..12]
        .try_into()
        .unwrap();
    let private = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "key generation failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(private.as_ref()).map_err(|_| INVALID)?;
    let mut encrypted = Zeroizing::new(private.as_ref().to_vec());
    cipher(&pass, &salt)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aad(app),
            &mut *encrypted,
        )
        .map_err(|_| INVALID)?;
    let blob = [VERSION, &salt, &nonce, &encrypted].concat();
    #[cfg(windows)]
    let blob = super::windows::protect(&format!("app/{app}"), &blob)?;
    let mut options = fs::OpenOptions::new();
    #[cfg(target_os = "linux")]
    options.mode(0o600);
    let mut file = options
        .create_new(true)
        .write(true)
        .open(key_path(path))
        .map_err(|_| "cannot create application key")?;
    file.write_all(&blob)
        .map_err(|_| "cannot write application key")?;
    println!("{}", serde_json::json!({(app):pair.public_key().as_ref()}));
    Ok(())
}

fn unlock(path: &Path, app: &str, pipe: bool) -> Result<Ed25519KeyPair, String> {
    let mut options = fs::OpenOptions::new();
    #[cfg(target_os = "linux")]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = options
        .read(true)
        .open(key_path(path))
        .map_err(|_| INVALID)?;
    let meta = file.metadata().map_err(|_| INVALID)?;
    #[cfg(target_os = "linux")]
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("application key must be private".into());
    }
    if !meta.is_file() {
        return Err("application key must be private".into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    #[cfg(windows)]
    let mut bytes = super::windows::unprotect(&format!("app/{app}"), &bytes)?;
    if !(69..=4096).contains(&bytes.len()) || !bytes.starts_with(VERSION) {
        return Err(INVALID.into());
    }
    let password = passphrase(pipe)?;
    let nonce = aead::Nonce::try_assume_unique_for_key(&bytes[40..52]).map_err(|_| INVALID)?;
    let raw = cipher(&password, &bytes[8..40])?
        .open_in_place(nonce, aad(app), &mut bytes[52..])
        .map_err(|_| INVALID)?;
    Ed25519KeyPair::from_pkcs8(raw).map_err(|_| INVALID.into())
}

#[cfg(target_os = "linux")]
fn ring() -> Result<KeyRing, String> {
    KeyRing::from_special_id(KeyRingIdentifier::Session, false).map_err(|_| NO_RING.into())
}

#[cfg(target_os = "linux")]
fn isolate() -> Result<(), String> {
    // SAFETY: KEYCTL_JOIN_SESSION_KEYRING with a null name creates an anonymous
    // ring for this launcher. KEYCTL_SETPERM takes scalar arguments only.
    let id = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::KEYCTL_JOIN_SESSION_KEYRING,
            0usize,
            0usize,
            0usize,
            0usize,
        )
    };
    if id < 0
        || unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                libc::KEYCTL_SETPERM,
                id,
                0x3f000000usize,
                0usize,
                0usize,
            )
        } < 0
    {
        return Err(NO_RING.into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn description(app: &str) -> String {
    format!("ual-session-{app}")
}

#[cfg(target_os = "linux")]
pub fn identity(app: &str) -> Result<(String, Ed25519KeyPair), String> {
    let key = ring()?
        .search(&description(app))
        .map_err(|_| "no session for this application")?;
    let secret = Zeroizing::new(key.read_to_vec().map_err(|_| NO_RING)?);
    let split = secret.iter().position(|b| *b == 0).ok_or(NO_RING)?;
    let address = std::str::from_utf8(&secret[..split])
        .map_err(|_| NO_RING)?
        .to_owned();
    let pair = Ed25519KeyPair::from_pkcs8(&secret[split + 1..]).map_err(|_| NO_RING)?;
    Ok((address, pair))
}

pub fn run(
    path: &Path,
    app: &str,
    pipe: bool,
    args: &[&str],
    #[cfg(windows)] client: Option<crate::ClientIdentity>,
    #[cfg(windows)] language: Option<un_agent_link::language::ReplyLanguage>,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let (cmd, args) = args.split_first().ok_or("app-run requires a command")?;
    #[cfg(target_os = "linux")]
    isolate()?;
    #[cfg(windows)]
    if args.is_empty() {
        return Err("app-run requires a built-in command".into());
    }
    let private = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "session key generation failed")?;
    let session =
        Ed25519KeyPair::from_pkcs8(private.as_ref()).map_err(|_| "invalid session key")?;
    let socket = socket(path);
    let registration = Control::Register {
        initial_banner: None,
        initial_tags: None,
        public: session.public_key().as_ref().try_into().unwrap(),
        scope_key: None,
        preferred_id: None,
        resume_scope: None,
        thread_id: None,
    };
    let (data, _) = request(
        &socket,
        &unlock(path, app, pipe)?,
        app,
        &registration,
        Duration::ZERO,
    )?;
    let actor = data["address"].as_str().ok_or("invalid registration")?;
    #[cfg(windows)]
    let result = std::thread::scope(|scope| {
        let (stop, rx) = std::sync::mpsc::channel::<()>();
        let renewal = (&socket, &session);
        scope.spawn(move || {
            while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                rx.recv_timeout(Duration::from_secs(30))
            {
                if request(renewal.0, renewal.1, actor, &Control::Renew, Duration::ZERO).is_err() {
                    eprintln!("session renewal failed");
                }
            }
        });
        let result = crate::execute(
            args,
            actor.to_owned(),
            crate::Backend::Socket(
                socket.clone(),
                Box::new(
                    Ed25519KeyPair::from_pkcs8(private.as_ref()).expect("validated session key"),
                ),
            ),
            client,
            language,
        );
        drop(stop);
        result
    });
    #[cfg(target_os = "linux")]
    let result = (|| {
        let mut payload =
            Zeroizing::new(Vec::with_capacity(actor.len() + 1 + private.as_ref().len()));
        payload.extend_from_slice(actor.as_bytes());
        payload.push(0);
        payload.extend_from_slice(private.as_ref());
        let key = ring()?
            .add_key(&description(app), &payload[..])
            .map_err(|_| NO_RING)?;
        // Possessor view/read/search only. UID, group and other permissions are empty.
        key.set_perms(KeyPermissions::from_u32(0x0b000000))
            .map_err(|_| NO_RING)?;
        let mut child = Command::new(cmd)
            .args(args)
            .spawn()
            .map_err(|_| "application start failed")?;
        let mut renewed = Instant::now();
        loop {
            if let Some(status) = child.try_wait().map_err(|_| "application wait failed")? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("application exited with {status}"))
                };
            }
            if renewed.elapsed() >= Duration::from_secs(30) {
                if request(&socket, &session, actor, &Control::Renew, Duration::ZERO).is_err() {
                    eprintln!("session renewal failed");
                }
                renewed = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    })();
    let leave = request(&socket, &session, actor, &Control::Leave, Duration::ZERO);
    result?;
    leave.map(|_| ())
}
