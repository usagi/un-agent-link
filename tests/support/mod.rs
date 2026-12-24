// Disposable CA per test. The CA key stays outside the node directories.
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ED25519,
};
use std::{fs, io::Write, path::Path};

fn write_private(path: &Path, data: &[u8]) {
    let mut opts = fs::File::options();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).unwrap();
    file.write_all(data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, "TestCA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

pub fn issue(dir: &Path, name: &str) {
    let ca = dir.parent().unwrap();
    let ca_cert_path = ca.join("ca.pem");
    let ca_key_path = ca.join("ca.key");
    if !ca_cert_path.exists() {
        let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let ca_cert = ca_params().self_signed(&ca_key).unwrap();
        fs::write(&ca_cert_path, ca_cert.pem()).unwrap();
        write_private(&ca_key_path, ca_key.serialize_pem().as_bytes());
    }
    let ca_key = KeyPair::from_pem(&fs::read_to_string(&ca_key_path).unwrap()).unwrap();
    let issuer = Issuer::new(ca_params(), ca_key);

    fs::copy(&ca_cert_path, dir.join("ca.pem")).unwrap();
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, name);
    leaf.is_ca = IsCa::NoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let node_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let node_cert = leaf.signed_by(&node_key, &issuer).unwrap();
    write_private(&dir.join("node.key"), node_key.serialize_pem().as_bytes());
    fs::write(dir.join("node.pem"), node_cert.pem()).unwrap();
}
