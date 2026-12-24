// Disposable CA per test. The CA key stays outside the node directories.
use std::{fs, path::Path, process::Command};

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("OpenSSL required for TLS tests");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn issue(dir: &Path, name: &str) {
    let ca = dir.parent().unwrap();
    if !ca.join("ca.pem").exists() {
        openssl(
            ca,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-subj",
                "/CN=TestCA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
    }
    fs::copy(ca.join("ca.pem"), dir.join("ca.pem")).unwrap();
    openssl(
        dir,
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "node.key",
            "-out",
            "request.csr",
            "-subj",
            &format!("/CN={name}"),
        ],
    );
    fs::write(
        dir.join("extensions"),
        concat!(
            "basicConstraints=critical,CA:FALSE\n",
            "keyUsage=critical,digitalSignature\n",
            "extendedKeyUsage=serverAuth,clientAuth\n",
            "subjectAltName=IP:127.0.0.1\n",
        ),
    )
    .unwrap();
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "request.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "../ca.key",
            "-days",
            "1",
            "-extfile",
            "extensions",
            "-out",
            "node.pem",
        ],
    );
}
