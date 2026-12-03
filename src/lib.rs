pub mod adi;
pub mod auth;
pub mod ckks;
pub mod cli;
pub mod cloudkit;
pub mod commands;
pub mod config;
pub mod cxf;
pub mod error;
pub mod group_write;
pub mod groups;
pub mod kcsharing;
pub mod model;
pub mod octagon;
pub mod output;
pub mod pcs;
pub mod push;
pub mod store;
pub mod totp;
#[cfg(feature = "tui")]
pub mod tui;
pub mod vault;
pub mod wire;

/// Apple's published roots. `gsa.apple.com` chains to the 2006 root, which
/// many Mozilla-derived CA bundles no longer ship, so a client that trusts
/// only the platform store fails the TLS handshake before it can sign in.
const APPLE_ROOT_CA: &[u8] = include_bytes!("auth/certs/AppleRootCA.der");
const APPLE_ROOT_CA_G3: &[u8] = include_bytes!("auth/certs/AppleRootCA-G3.der");

/// Install the rustls provider reqwest expects once per process. apw builds
/// reqwest without a bundled TLS provider so the binary links ring instead of
/// AWS-LC, which means every client construction needs this first.
pub(crate) fn install_tls_provider() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A client builder that trusts the platform store plus Apple's roots.
///
/// `add_root_certificate` extends the platform verifier instead of replacing
/// it, so non-Apple hosts keep whatever trust the system store provides. The
/// builder fails on Android and wasm, where extra anchors are unsupported.
/// Without the Apple roots, every Apple request fails on systems whose bundle
/// dropped the legacy root, even though the device identity and password are
/// fine.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    install_tls_provider();
    let mut builder = reqwest::Client::builder();
    for der in [APPLE_ROOT_CA, APPLE_ROOT_CA_G3] {
        let certificate =
            reqwest::Certificate::from_der(der).expect("the embedded Apple root CA is valid DER");
        builder = builder.add_root_certificate(certificate);
    }
    builder
}

pub fn run() -> i32 {
    install_tls_provider();
    cli::run()
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    fn fingerprint(der: &[u8]) -> String {
        Sha256::digest(der)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn the_embedded_apple_roots_are_valid_certificates() {
        for (der, expected) in [
            (
                super::APPLE_ROOT_CA,
                "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
            ),
            (
                super::APPLE_ROOT_CA_G3,
                "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179",
            ),
        ] {
            reqwest::Certificate::from_der(der).expect("embedded Apple root CA");
            assert_eq!(fingerprint(der), expected);
        }
    }
}
