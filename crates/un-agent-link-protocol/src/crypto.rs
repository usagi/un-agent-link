//! Cryptographic primitives: strict Ed25519, X25519, SHA-256, HKDF, HMAC, AES-256-GCM,
//! PBKDF2-HMAC-SHA256, and RFC 9180 HPKE Mode Base (§4.1).

use crate::ProtocolError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use ring::hkdf;
use ring::hmac;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt;
use std::num::NonZeroU32;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Fill a fixed-size array with OS CSPRNG bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], ProtocolError> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| ProtocolError::Crypto("csprng failure"))?;
    Ok(out)
}

/// Compute SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Compute SHA-256 over concatenated byte slices.
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&SHA256);
    for p in parts {
        ctx.update(p);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// HKDF-SHA256 Extract (`PRK`).
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let s = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    Zeroizing::new(hmac_sha256(s, ikm))
}

/// HKDF-SHA256 Expand into an arbitrary output buffer (max `255 * 32` bytes).
pub fn hkdf_sha256_expand(
    prk: &[u8; 32],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    struct Len(usize);
    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    if len > 255 * 32 {
        return Err(ProtocolError::Crypto("hkdf output too large"));
    }
    let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Len(len))
        .map_err(|_| ProtocolError::Crypto("hkdf expand failed"))?;
    let mut out = Zeroizing::new(vec![0u8; len]);
    okm.fill(&mut out)
        .map_err(|_| ProtocolError::Crypto("hkdf fill failed"))?;
    Ok(out)
}

/// One-shot HKDF-SHA256 (Extract + Expand).
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let prk = hkdf_sha256_extract(salt, ikm);
    hkdf_sha256_expand(&prk, info, len)
}

/// HMAC-SHA256 tag.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Constant-time HMAC-SHA256 verification.
pub fn hmac_sha256_verify(
    key: &[u8],
    msg: &[u8],
    expected_tag: &[u8; 32],
) -> Result<(), ProtocolError> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::verify(&k, msg, expected_tag).map_err(|_| ProtocolError::InvalidSignature)
}

/// Constant-time byte-slice equality check (uses ring's HMAC comparison).
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"ual-ct-eq");
    let ta = hmac::sign(&key, a);
    hmac::verify(&key, b, ta.as_ref()).is_ok()
}

/// Derive a 32-byte key via PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], ProtocolError> {
    let iter =
        NonZeroU32::new(iterations).ok_or(ProtocolError::Crypto("zero pbkdf2 iterations"))?;
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        passphrase.as_bytes(),
        &mut out,
    );
    Ok(out)
}

/// AES-256-GCM seal returning `(nonce_12, ciphertext_plus_tag)`.
pub fn aes_256_gcm_seal(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), ProtocolError> {
    let unbound =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| ProtocolError::Crypto("invalid aes key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    let res = aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut buf,
    );
    if res.is_err() {
        buf.zeroize();
        return Err(ProtocolError::Crypto("aes-256-gcm seal failed"));
    }
    Ok((nonce, buf))
}

/// AES-256-GCM open returning plaintext.
pub fn aes_256_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if ciphertext_and_tag.len() < 16 {
        return Err(ProtocolError::Crypto("aes-256-gcm ciphertext too short"));
    }
    let unbound =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| ProtocolError::Crypto("invalid aes key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = ciphertext_and_tag.to_vec();
    let plain = aead
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| ProtocolError::Crypto("aes-256-gcm authentication failed"))?;
    let out = plain.to_vec();
    buf.zeroize();
    Ok(out)
}

/// Ed25519 keypair (zeroized on drop via `ed25519_dalek`).
pub struct Ed25519Keypair {
    signing: SigningKey,
}

impl fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519Keypair([REDACTED])")
    }
}

impl Ed25519Keypair {
    pub fn generate() -> Result<Self, ProtocolError> {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::from_seed(*seed))
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// Encode this keypair as unencrypted PKCS#8 v1 DER (for `rcgen` interoperability).
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        // RFC 8410 Ed25519 OneAsymmetricKey / PrivateKeyInfo prefix (16 bytes) + 32-byte seed = 48 bytes.
        const PKCS8_ED25519_PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut out = Zeroizing::new(Vec::with_capacity(48));
        out.extend_from_slice(&PKCS8_ED25519_PREFIX);
        out.extend_from_slice(&self.signing.to_bytes());
        out
    }

    /// Decode an Ed25519 PKCS#8 v1 DER private key produced by `to_pkcs8_der` or `rcgen`.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, ProtocolError> {
        const PREFIX: [u8; 16] = [
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        if der.len() == 48 && der[..16] == PREFIX {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&der[16..48]);
            return Ok(Self::from_seed(*seed));
        }
        Err(ProtocolError::Crypto("unsupported ed25519 pkcs8 der"))
    }
}

/// Strict Ed25519 signature verification (canonical `S`, rejects small-order/identity public keys, §4.1).
pub fn ed25519_verify_strict(
    public_bytes: &[u8; 32],
    msg: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), ProtocolError> {
    let vk = VerifyingKey::from_bytes(public_bytes).map_err(|_| ProtocolError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(ProtocolError::InvalidSignature);
    }
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(msg, &sig)
        .map_err(|_| ProtocolError::InvalidSignature)
}

/// X25519 secret key wrapper (zeroized on drop).
pub struct X25519Secret {
    secret: StaticSecret,
}

impl fmt::Debug for X25519Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519Secret([REDACTED])")
    }
}

impl X25519Secret {
    pub fn generate() -> Result<Self, ProtocolError> {
        let bytes = Zeroizing::new(random_bytes::<32>()?);
        Ok(Self::from_bytes(*bytes))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            secret: StaticSecret::from(bytes),
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        X25519Public::from(&self.secret).to_bytes()
    }

    /// Perform X25519 Diffie-Hellman rejecting all-zero shared secrets (RFC 7748).
    pub fn diffie_hellman(
        &self,
        peer_public: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, ProtocolError> {
        let peer = X25519Public::from(*peer_public);
        let shared = Zeroizing::new(self.secret.diffie_hellman(&peer).to_bytes());
        if shared.iter().all(|b| *b == 0) {
            return Err(ProtocolError::Crypto("x25519 low-order point rejected"));
        }
        Ok(shared)
    }
}

/// RFC 9180 HPKE Mode Base ciphersuite constants.
pub const HPKE_KEM_X25519_HKDF_SHA256: u16 = 0x0020;
pub const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
pub const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;

fn hpke_labeled_extract(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        7 + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    hkdf_sha256_extract(salt, &labeled_ikm)
}

fn hpke_labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let mut labeled_info = Zeroizing::new(Vec::with_capacity(
        2 + 7 + suite_id.len() + label.len() + info.len(),
    ));
    labeled_info.extend_from_slice(&(len as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    hkdf_sha256_expand(prk, &labeled_info, len)
}

fn hpke_kem_suite_id() -> [u8; 5] {
    let mut id = [0u8; 5];
    id[..3].copy_from_slice(b"KEM");
    id[3..5].copy_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
    id
}

fn hpke_suite_id(aead_id: u16) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
    id[6..8].copy_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    id[8..10].copy_from_slice(&aead_id.to_be_bytes());
    id
}

fn hpke_extract_and_expand(
    dh: &[u8; 32],
    kem_context: &[u8; 64],
) -> Result<Zeroizing<[u8; 32]>, ProtocolError> {
    let suite = hpke_kem_suite_id();
    let eae_prk = hpke_labeled_extract(&suite, b"", b"eae_prk", dh);
    let ss_vec = hpke_labeled_expand(&suite, &eae_prk, b"shared_secret", kem_context, 32)?;
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(&ss_vec);
    Ok(ss)
}

/// Output of RFC 9180 HPKE Base key schedule (seq = 0). Secrets are zeroized on drop and redacted in `Debug`.
pub struct HpkeBaseContext {
    enc: [u8; 32],
    shared_secret: [u8; 32],
    key_schedule_context: Vec<u8>,
    secret: [u8; 32],
    key: Vec<u8>,
    base_nonce: [u8; 12],
    exporter_secret: [u8; 32],
}

impl Drop for HpkeBaseContext {
    fn drop(&mut self) {
        self.shared_secret.zeroize();
        self.secret.zeroize();
        self.key.zeroize();
        self.base_nonce.zeroize();
        self.exporter_secret.zeroize();
    }
}

impl fmt::Debug for HpkeBaseContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeBaseContext")
            .field("enc", &self.enc)
            .field("secret", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl HpkeBaseContext {
    pub fn enc(&self) -> &[u8; 32] {
        &self.enc
    }

    pub fn shared_secret(&self) -> &[u8; 32] {
        &self.shared_secret
    }

    pub fn key_schedule_context(&self) -> &[u8] {
        &self.key_schedule_context
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn base_nonce(&self) -> &[u8; 12] {
        &self.base_nonce
    }

    pub fn exporter_secret(&self) -> &[u8; 32] {
        &self.exporter_secret
    }
}

fn hpke_key_schedule_base(
    aead_id: u16,
    shared_secret: &[u8; 32],
    info: &[u8],
    enc: [u8; 32],
) -> Result<HpkeBaseContext, ProtocolError> {
    let nk = match aead_id {
        HPKE_AEAD_AES_128_GCM => 16,
        HPKE_AEAD_AES_256_GCM => 32,
        _ => return Err(ProtocolError::Hpke("unsupported aead id")),
    };
    let suite = hpke_suite_id(aead_id);
    let psk_id_hash = hpke_labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = hpke_labeled_extract(&suite, b"", b"info_hash", info);
    let mut ks_ctx = Vec::with_capacity(1 + 32 + 32);
    ks_ctx.push(0x00); // mode_base
    ks_ctx.extend_from_slice(&*psk_id_hash);
    ks_ctx.extend_from_slice(&*info_hash);

    let secret = hpke_labeled_extract(&suite, shared_secret, b"secret", b"");
    let key_z = hpke_labeled_expand(&suite, &secret, b"key", &ks_ctx, nk)?;
    let nonce_vec = hpke_labeled_expand(&suite, &secret, b"base_nonce", &ks_ctx, 12)?;
    let exp_vec = hpke_labeled_expand(&suite, &secret, b"exp", &ks_ctx, 32)?;
    let mut base_nonce = [0u8; 12];
    base_nonce.copy_from_slice(&nonce_vec);
    let mut exporter_secret = [0u8; 32];
    exporter_secret.copy_from_slice(&exp_vec);

    Ok(HpkeBaseContext {
        enc,
        shared_secret: *shared_secret,
        key_schedule_context: ks_ctx,
        secret: *secret,
        key: key_z.to_vec(),
        base_nonce,
        exporter_secret,
    })
}

/// Deterministic RFC 9180 HPKE Base setup for sender (supports AES-128-GCM and AES-256-GCM).
pub fn hpke_setup_base_sender_with_ephemeral(
    aead_id: u16,
    ephemeral_sk: &X25519Secret,
    recipient_pk: &[u8; 32],
    info: &[u8],
) -> Result<HpkeBaseContext, ProtocolError> {
    let enc = ephemeral_sk.public_bytes();
    let dh = ephemeral_sk.diffie_hellman(recipient_pk)?;
    let mut kem_ctx = [0u8; 64];
    kem_ctx[..32].copy_from_slice(&enc);
    kem_ctx[32..].copy_from_slice(recipient_pk);
    let ss = hpke_extract_and_expand(&dh, &kem_ctx)?;
    hpke_key_schedule_base(aead_id, &ss, info, enc)
}

/// Single-shot RFC 9180 HPKE Base Seal (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `aead_id`).
pub fn hpke_seal_base_with_ephemeral(
    aead_id: u16,
    ephemeral_sk: &X25519Secret,
    recipient_pk: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 32], Vec<u8>), ProtocolError> {
    let ctx = hpke_setup_base_sender_with_ephemeral(aead_id, ephemeral_sk, recipient_pk, info)?;
    let alg = match aead_id {
        HPKE_AEAD_AES_128_GCM => &AES_128_GCM,
        HPKE_AEAD_AES_256_GCM => &AES_256_GCM,
        _ => return Err(ProtocolError::Hpke("unsupported aead id")),
    };
    let unbound =
        UnboundKey::new(alg, &ctx.key).map_err(|_| ProtocolError::Hpke("bad hpke key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    if aead
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(ctx.base_nonce),
            Aad::from(aad),
            &mut buf,
        )
        .is_err()
    {
        buf.zeroize();
        return Err(ProtocolError::Hpke("hpke seal failed"));
    }
    Ok((ctx.enc, buf))
}

/// Single-shot RFC 9180 HPKE Base Seal using Protocol v2 ciphersuite (`AES-256-GCM`).
pub fn hpke_seal_base(
    recipient_pk: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 32], Vec<u8>), ProtocolError> {
    let eph = X25519Secret::generate()?;
    hpke_seal_base_with_ephemeral(
        HPKE_AEAD_AES_256_GCM,
        &eph,
        recipient_pk,
        info,
        aad,
        plaintext,
    )
}

/// Single-shot RFC 9180 HPKE Base Open (supports `aead_id` `0x0001` or `0x0002`).
pub fn hpke_open_base_suite(
    aead_id: u16,
    recipient_sk: &X25519Secret,
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if ciphertext_and_tag.len() < 16 {
        return Err(ProtocolError::Hpke("ciphertext too short"));
    }
    let pk_r = recipient_sk.public_bytes();
    let dh = recipient_sk.diffie_hellman(enc)?;
    let mut kem_ctx = [0u8; 64];
    kem_ctx[..32].copy_from_slice(enc);
    kem_ctx[32..].copy_from_slice(&pk_r);
    let ss = hpke_extract_and_expand(&dh, &kem_ctx)?;
    let ctx = hpke_key_schedule_base(aead_id, &ss, info, *enc)?;
    let alg = match aead_id {
        HPKE_AEAD_AES_128_GCM => &AES_128_GCM,
        HPKE_AEAD_AES_256_GCM => &AES_256_GCM,
        _ => return Err(ProtocolError::Hpke("unsupported aead id")),
    };
    let unbound =
        UnboundKey::new(alg, &ctx.key).map_err(|_| ProtocolError::Hpke("bad hpke key"))?;
    let aead = LessSafeKey::new(unbound);
    let mut buf = ciphertext_and_tag.to_vec();
    let plain = aead
        .open_in_place(
            Nonce::assume_unique_for_key(ctx.base_nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| ProtocolError::Hpke("hpke open failed"))?;
    let out = plain.to_vec();
    buf.zeroize();
    Ok(out)
}

/// Single-shot RFC 9180 HPKE Base Open using Protocol v2 ciphersuite (`AES-256-GCM`).
pub fn hpke_open_base(
    recipient_sk: &X25519Secret,
    enc: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    hpke_open_base_suite(
        HPKE_AEAD_AES_256_GCM,
        recipient_sk,
        enc,
        info,
        aad,
        ciphertext_and_tag,
    )
}
