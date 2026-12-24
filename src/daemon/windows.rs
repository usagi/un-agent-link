//! User-scoped DPAPI and local-only byte-mode named pipes.
use super::{LIMIT, Response, Shared, TIMEOUT, auth, handle};
use ring::{digest, signature::Ed25519KeyPair};
use std::{
    fs::File,
    io,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr::{null, null_mut},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    time::timeout,
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, LocalFree},
    Security::{Authorization::*, Cryptography::*, *},
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, SECURITY_IDENTIFICATION},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
use zeroize::{Zeroize, Zeroizing};

pub fn input_pipe() -> Result<File, String> {
    let handle = io::stdin()
        .as_handle()
        .try_clone_to_owned()
        .map_err(|_| "no input")?;
    // SAFETY: the duplicated handle stays open during the call.
    if unsafe { GetFileType(handle.as_raw_handle()) } != FILE_TYPE_PIPE {
        return Err("standard input must be a pipe".into());
    }
    Ok(handle.into())
}

pub fn protect(purpose: &str, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    dpapi(purpose, input, true)
}
pub fn unprotect(purpose: &str, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    dpapi(purpose, input, false)
}

fn dpapi(purpose: &str, input: &[u8], seal: bool) -> Result<Zeroizing<Vec<u8>>, String> {
    fn blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, String> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: data.len().try_into().map_err(|_| "key too large")?,
            pbData: data.as_ptr().cast_mut(),
        })
    }
    if input.is_empty() || input.len() > 65536 {
        return Err("invalid key size".into());
    }
    let data = blob(input)?;
    let label = format!("UN-AgentLink/v1/{purpose}");
    let entropy = blob(label.as_bytes())?;
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: both input blobs borrow live read-only bytes. DPAPI allocates
    // the result with LocalAlloc and supplies its exact byte count.
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &data,
                null(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &data,
                null_mut(),
                &entropy,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return Err("DPAPI key protection failed".into());
        }
        let bytes = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let result = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}

pub(crate) fn user_sid() -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: successful OpenProcessToken transfers a handle to OwnedHandle.
    // The word buffer is aligned for TOKEN_USER and remains live through conversion.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut buf = [0usize; 128];
        let mut len = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            size_of_val(&buf) as u32,
            &mut len,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

// SAFETY: caller supplies a SID backed by a live token or security descriptor.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    unsafe {
        let mut ptr = null_mut();
        if sid.is_null() || ConvertSidToStringSidW(sid, &mut ptr) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
        LocalFree(ptr.cast());
        Ok(value)
    }
}

pub(crate) fn instance(name: &str, sid: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;;GA;;;{sid})\0")
        .encode_utf16()
        .collect();
    let mut sd = null_mut();
    // SAFETY: SDDL is terminated. The descriptor and attributes stay live
    // through CreateNamedPipeW, which copies the security information.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let result = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attrs).cast());
        LocalFree(sd);
        result
    }
}

pub(crate) fn verify_owner(pipe: &impl AsRawHandle) -> io::Result<()> {
    let mut owner = null_mut();
    let mut sd = null_mut();
    // SAFETY: owner points into sd until LocalFree. Reject unavailable owner
    // information before signing any challenge from this pipe.
    let sid = unsafe {
        let status = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let result = sid_string(owner);
        LocalFree(sd);
        result?
    };
    if sid != user_sid()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn pipe_name(path: &Path) -> io::Result<String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let hash = digest::digest(&digest::SHA256, dir.as_os_str().as_encoded_bytes());
    let hex: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(r"\\.\pipe\un-agent-link-{hex}"))
}

pub const MAX_RESPONSE: u32 = 32 * 1024 * 1024;
pub async fn read_frame(stream: &mut (impl AsyncReadExt + Unpin), max: u32) -> io::Result<Vec<u8>> {
    let n = stream.read_u32_le().await?;
    if n == 0 || n > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; n as usize];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

pub async fn write_frame(
    stream: &mut (impl AsyncWriteExt + Unpin),
    data: &[u8],
    max: u32,
) -> io::Result<()> {
    if data.is_empty() || data.len() > max as usize {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_u32_le(data.len() as u32).await?;
    stream.write_all(data).await
}

pub fn request(
    path: &Path,
    key: &Ed25519KeyPair,
    actor: &str,
    call: &impl serde::Serialize,
    elapsed: Duration,
) -> Response {
    let exchange = async {
        let name = pipe_name(path)?;
        let mut stream = loop {
            match ClientOptions::new()
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&name)
            {
                Ok(client) => break client,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(e) => return Err(e),
            }
        };
        verify_owner(&stream)?;
        let data = serde_json::to_vec(&(actor, call, elapsed))?;
        let mut nonce = [0; 32];
        stream.read_exact(&mut nonce).await?;
        stream
            .write_all(key.sign(&auth::signed(&nonce, &data)).as_ref())
            .await?;
        write_frame(&mut stream, &data, LIMIT as u32).await?;
        let response = read_frame(&mut stream, MAX_RESPONSE).await?;
        let _ = stream.write_u8(1).await;
        Ok(serde_json::from_slice::<Response>(&response)?)
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "IPC runtime")?
        .block_on(async { timeout(TIMEOUT, exchange).await })
        .map_err(|_| "IPC timeout")?
        .map_err(|e| format!("IPC failure: {e}"))?
}

pub async fn listen(
    path: &Path,
    db: Shared,
    registry: Arc<Mutex<auth::Registry>>,
    hook_dir: Option<std::path::PathBuf>,
) -> Result<(), String> {
    let name = pipe_name(path).map_err(|_| "invalid pipe directory")?;
    let sid = user_sid().map_err(|_| "cannot identify pipe user")?;
    let mut server = instance(&name, &sid, true).map_err(|e| format!("cannot create pipe: {e}"))?;
    loop {
        let connected = match server.connect().await {
            Ok(()) => true,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) || e.raw_os_error()
                    == Some(windows_sys::Win32::Foundation::ERROR_NO_DATA as i32) =>
            {
                false
            }
            Err(_) => return Err("pipe accept failed".into()),
        };
        let next = instance(&name, &sid, false).map_err(|_| "pipe creation failed")?;
        if connected {
            tokio::spawn(timeout(
                TIMEOUT,
                handle(server, db.clone(), registry.clone(), hook_dir.clone()),
            ));
        }
        server = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dpapi_requires_correct_context() {
        let key = auth::challenge().unwrap();
        let blob = protect("node/demo", &key).unwrap();
        assert_eq!(unprotect("node/demo", &blob).unwrap().as_slice(), key);
        assert!(unprotect("session/demo", &blob).is_err());
        assert!(unprotect("node/demo", &key).is_err());
    }

    #[tokio::test]
    async fn reject_invalid_lengths_before_allocation() {
        for length in [0, LIMIT as u32 + 1, u32::MAX] {
            let bytes = length.to_le_bytes();
            assert_eq!(
                read_frame(&mut &bytes[..], LIMIT as u32)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        let mut truncated = &[2u8, 0, 0, 0, 1][..];
        assert!(read_frame(&mut truncated, 2).await.is_err());
    }
}
