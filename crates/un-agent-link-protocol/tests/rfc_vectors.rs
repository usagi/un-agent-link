//! Verbatim RFC 9180 (HPKE Base) and RFC 9382 (SPAKE2) test vectors, plus Protocol v2 suite KATs.

use un_agent_link_protocol::crypto::{
    HPKE_AEAD_AES_128_GCM, HPKE_AEAD_AES_256_GCM, X25519Secret, hpke_open_base,
    hpke_open_base_suite, hpke_seal_base, hpke_seal_base_with_ephemeral,
    hpke_setup_base_sender_with_ephemeral,
};
use un_agent_link_protocol::onboarding::spake2_transcript_and_keys;

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(clean.len().is_multiple_of(2));
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().unwrap()
}

#[test]
fn rfc9180_appendix_a_1_1_hpke_base_vector() {
    let info = hex("4f6465206f6e2061204772656369616e2055726e");
    let sk_e = X25519Secret::from_bytes(hex32(
        "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
    ));
    let pk_r = hex32("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let sk_r = X25519Secret::from_bytes(hex32(
        "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
    ));
    assert_eq!(sk_r.public_bytes(), pk_r);

    let ctx = hpke_setup_base_sender_with_ephemeral(HPKE_AEAD_AES_128_GCM, &sk_e, &pk_r, &info)
        .expect("setup");

    assert_eq!(
        *ctx.enc(),
        hex32("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
    );
    assert_eq!(
        *ctx.shared_secret(),
        hex32("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc")
    );
    assert_eq!(
        ctx.key_schedule_context(),
        hex(
            "00725611c9d98c07c03f60095cd32d400d8347d45ed67097bbad50fc56da742d07cb6cffde367bb0565ba28bb02c90744a20f5ef37f30523526106f637abb05449"
        )
    );
    assert_eq!(
        *ctx.secret(),
        hex32("12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397")
    );
    assert_eq!(ctx.key(), hex("4531685d41d65f03dc48f6b8302c05b0"));
    assert_eq!(
        *ctx.base_nonce(),
        hex("56d890e5accaaf011cff4b7d").as_slice()
    );
    assert_eq!(
        *ctx.exporter_secret(),
        hex32("45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8")
    );

    // Sequence 0 encryption / decryption.
    let pt = hex("4265617574792069732074727574682c20747275746820626561757479");
    let aad = hex("436f756e742d30");
    let (enc, ct) =
        hpke_seal_base_with_ephemeral(HPKE_AEAD_AES_128_GCM, &sk_e, &pk_r, &info, &aad, &pt)
            .expect("seal");
    assert_eq!(
        ct,
        hex(
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
        )
    );
    let opened =
        hpke_open_base_suite(HPKE_AEAD_AES_128_GCM, &sk_r, &enc, &info, &aad, &ct).expect("open");
    assert_eq!(opened, pt);

    // Protocol v2 default suite (AES-256-GCM) deterministic check & tamper rejection.
    let ctx256 = hpke_setup_base_sender_with_ephemeral(HPKE_AEAD_AES_256_GCM, &sk_e, &pk_r, &info)
        .expect("setup aes256");
    assert_eq!(ctx256.key().len(), 32);
    assert_eq!(ctx256.enc(), ctx.enc());
    assert_eq!(ctx256.shared_secret(), ctx.shared_secret());
    let (enc256_a, ct256_a) =
        hpke_seal_base_with_ephemeral(HPKE_AEAD_AES_256_GCM, &sk_e, &pk_r, &info, &aad, &pt)
            .expect("seal aes256 det");
    let (enc256_b, ct256_b) =
        hpke_seal_base_with_ephemeral(HPKE_AEAD_AES_256_GCM, &sk_e, &pk_r, &info, &aad, &pt)
            .expect("seal aes256 det 2");
    assert_eq!(enc256_a, enc256_b);
    assert_eq!(ct256_a, ct256_b);
    assert_eq!(
        hpke_open_base(&sk_r, &enc256_a, &info, &aad, &ct256_a).unwrap(),
        pt
    );
    assert!(hpke_open_base(&sk_r, &enc256_a, &info, b"tampered", &ct256_a).is_err());

    let (enc2, ct2) = hpke_seal_base(&pk_r, &info, &aad, &pt).expect("seal aes256 random");
    assert_eq!(hpke_open_base(&sk_r, &enc2, &info, &aad, &ct2).unwrap(), pt);
    const { assert!(HPKE_AEAD_AES_256_GCM == 0x0002) };
}

#[test]
fn rfc9382_appendix_b_spake2_transcript_and_keys_vector() {
    let w = hex("2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f");
    let pa = hex(
        "04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c",
    );
    let pb = hex(
        "0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7",
    );
    let k = hex(
        "0412af7e89717850671913e6b469ace67bd90a4df8ce45c2af19010175e37eed69f75897996d539356e2fa6a406d528501f907e04d97515fbe83db277b715d3325",
    );

    let sched = spake2_transcript_and_keys(b"server", b"client", &pa, &pb, &k, &w, b"").unwrap();

    assert_eq!(
        *sched.hash_tt(),
        hex32("0e0672dc86f8e45565d338b0540abe6915bdf72e2b35b5c9e5663168e960a91b")
    );
    assert_eq!(
        *sched.ke(),
        hex("0e0672dc86f8e45565d338b0540abe69").as_slice()
    );
    assert_eq!(
        *sched.ka(),
        hex("15bdf72e2b35b5c9e5663168e960a91b").as_slice()
    );
    assert_eq!(
        *sched.kc_a(),
        hex("00c12546835755c86d8c0db7851ae86f").as_slice()
    );
    assert_eq!(
        *sched.kc_b(),
        hex("a9fa3406c3b781b93d804485430ca27a").as_slice()
    );
    assert_eq!(
        *sched.c_a(),
        hex32("58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0")
    );
    assert_eq!(
        *sched.c_b(),
        hex32("d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b")
    );
}
