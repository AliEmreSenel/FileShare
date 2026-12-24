//! TLS for modules. The handshake happens in the module, with *ring*. Who
//! encrypts what follows is up to the module: FileShare, which is much faster
//! where modules are interpreted ([`provider`]), or the module itself
//! ([`own_provider`]), as with any encryption it brings along.

use rustls::crypto::CryptoProvider;
use std::sync::{Arc, OnceLock};

/// For `rustls::{Client,Server}Config::builder_with_provider`: the module does
/// all of it.
pub fn own_provider() -> CryptoProvider {
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}

/// The same, with FileShare encrypting.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    let make = || {
        let ring = own_provider();
        #[cfg(target_os = "wasi")]
        let ring = outside::provider(ring);
        Arc::new(ring)
    };
    PROVIDER.get_or_init(make).clone()
}

#[cfg(target_os = "wasi")]
mod outside {
    use crate::wit::fileshare::module::crypto::{Cipher, Key};
    use rustls::{
        crypto::{
            cipher::{
                make_tls12_aad, make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage,
                Iv, KeyBlockShape, MessageDecrypter, MessageEncrypter, Nonce,
                OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls12AeadAlgorithm,
                Tls13AeadAlgorithm, UnsupportedOperationError,
            },
            CryptoProvider,
        },
        CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error,
        ProtocolVersion, SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
    };

    const TAG: usize = 16;
    /// What TLS 1.2 sends of an AES-GCM nonce.
    const EXPLICIT: usize = 8;

    /// The same, but for who encrypts.
    pub fn provider(ring: CryptoProvider) -> CryptoProvider {
        let common = |c: &CipherSuiteCommon| CipherSuiteCommon {
            suite: c.suite,
            hash_provider: c.hash_provider,
            confidentiality_limit: c.confidentiality_limit,
        };
        // Called once: what's leaked is there for good anyway.
        let suite = |s: &SupportedCipherSuite| match s {
            SupportedCipherSuite::Tls13(s) => {
                SupportedCipherSuite::Tls13(Box::leak(Box::new(Tls13CipherSuite {
                    common: common(&s.common),
                    hkdf_provider: s.hkdf_provider,
                    aead_alg: Box::leak(Box::new(Outside(cipher(s.common.suite)))),
                    quic: None,
                })))
            }
            SupportedCipherSuite::Tls12(s) => {
                SupportedCipherSuite::Tls12(Box::leak(Box::new(Tls12CipherSuite {
                    common: common(&s.common),
                    prf_provider: s.prf_provider,
                    kx: s.kx,
                    sign: s.sign,
                    aead_alg: Box::leak(Box::new(Outside(cipher(s.common.suite)))),
                })))
            }
        };
        CryptoProvider {
            cipher_suites: ring.cipher_suites.iter().map(suite).collect(),
            ..ring
        }
    }

    fn cipher(suite: CipherSuite) -> Cipher {
        use CipherSuite::*;
        match suite {
            TLS13_AES_128_GCM_SHA256
            | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => Cipher::Aes128Gcm,
            TLS13_AES_256_GCM_SHA384
            | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Cipher::Aes256Gcm,
            _ => Cipher::Chacha20Poly1305,
        }
    }

    struct Outside(Cipher);

    impl Outside {
        fn records(&self, key: AeadKey, iv: Iv, how: How) -> Box<Records> {
            let key = Key::make(self.0, key.as_ref()).expect("the length key_len() gives");
            Box::new(Records { key, iv, how })
        }
        fn length(&self) -> usize {
            match self.0 {
                Cipher::Aes128Gcm => 16,
                _ => 32,
            }
        }
        /// TLS 1.2 sends part of the nonce with AES-GCM only.
        fn tls12(&self) -> How {
            match self.0 {
                Cipher::Chacha20Poly1305 => How::Tls12,
                _ => How::Tls12Explicit,
            }
        }
    }

    impl Tls13AeadAlgorithm for Outside {
        fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
            self.records(key, iv, How::Tls13)
        }
        fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
            self.records(key, iv, How::Tls13)
        }
        fn key_len(&self) -> usize {
            self.length()
        }
        fn extract_keys(
            &self,
            _: AeadKey,
            _: Iv,
        ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
            Err(UnsupportedOperationError)
        }
    }

    impl Tls12AeadAlgorithm for Outside {
        fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
            self.records(key, Iv::copy(&[iv, extra].concat()), self.tls12())
        }
        fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
            let mut whole = [0; 12];
            whole[..iv.len()].copy_from_slice(iv);
            self.records(key, Iv::new(whole), self.tls12())
        }
        fn key_block_shape(&self) -> KeyBlockShape {
            let explicit = match self.tls12() {
                How::Tls12Explicit => EXPLICIT,
                _ => 0,
            };
            KeyBlockShape {
                enc_key_len: self.length(),
                fixed_iv_len: 12 - explicit,
                explicit_nonce_len: explicit,
            }
        }
        fn extract_keys(
            &self,
            _: AeadKey,
            _: &[u8],
            _: &[u8],
        ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
            Err(UnsupportedOperationError)
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum How {
        Tls13,
        Tls12,
        Tls12Explicit,
    }

    /// One direction of a connection.
    struct Records {
        key: Key,
        iv: Iv,
        how: How,
    }

    impl MessageEncrypter for Records {
        fn encrypt(
            &mut self,
            msg: OutboundPlainMessage<'_>,
            seq: u64,
        ) -> Result<OutboundOpaqueMessage, Error> {
            let nonce = Nonce::new(&self.iv, seq).0;
            let total = self.encrypted_payload_len(msg.payload.len());
            let mut data = msg.payload.to_vec();
            let mut payload = PrefixedPayload::with_capacity(total);
            let (typ, version, sealed) = match self.how {
                How::Tls13 => {
                    data.extend(msg.typ.to_array());
                    let sealed = self.key.seal(&nonce, &make_tls13_aad(total), &data);
                    // What it says it is on the outside.
                    let typ = ContentType::ApplicationData;
                    (typ, ProtocolVersion::TLSv1_2, sealed)
                }
                how => {
                    if how == How::Tls12Explicit {
                        payload.extend_from_slice(&nonce[12 - EXPLICIT..]);
                    }
                    let aad = make_tls12_aad(seq, msg.typ, msg.version, data.len());
                    (msg.typ, msg.version, self.key.seal(&nonce, &aad, &data))
                }
            };
            payload.extend_from_slice(&sealed.ok_or(Error::EncryptError)?);
            Ok(OutboundOpaqueMessage::new(typ, version, payload))
        }

        fn encrypted_payload_len(&self, len: usize) -> usize {
            len + TAG
                + match self.how {
                    // The real type goes inside.
                    How::Tls13 => 1,
                    How::Tls12 => 0,
                    How::Tls12Explicit => EXPLICIT,
                }
        }
    }

    impl MessageDecrypter for Records {
        fn decrypt<'a>(
            &mut self,
            mut msg: InboundOpaqueMessage<'a>,
            seq: u64,
        ) -> Result<InboundPlainMessage<'a>, Error> {
            let mut nonce = Nonce::new(&self.iv, seq).0;
            let mut data = &msg.payload[..];
            if self.how == How::Tls12Explicit {
                let explicit;
                (explicit, data) = data.split_at_checked(EXPLICIT).ok_or(Error::DecryptError)?;
                nonce[..12 - EXPLICIT].copy_from_slice(&self.iv_start());
                nonce[12 - EXPLICIT..].copy_from_slice(explicit);
            }
            let inside = data.len().checked_sub(TAG).ok_or(Error::DecryptError)?;
            let opened = match self.how {
                How::Tls13 => self.key.open(&nonce, &make_tls13_aad(data.len()), data),
                _ => {
                    let aad = make_tls12_aad(seq, msg.typ, msg.version, inside);
                    self.key.open(&nonce, &aad, data)
                }
            };
            let opened = opened.ok_or(Error::DecryptError)?;
            let into = msg.payload.get_mut(..opened.len());
            into.ok_or(Error::DecryptError)?.copy_from_slice(&opened);
            msg.payload.truncate(opened.len());
            match self.how {
                How::Tls13 => msg.into_tls13_unpadded_message(),
                _ if opened.len() > 1 << 14 => Err(Error::PeerSentOversizedRecord),
                _ => Ok(msg.into_plain_message()),
            }
        }
    }

    impl Records {
        /// The part of an AES-GCM nonce that TLS 1.2 doesn't send.
        fn iv_start(&self) -> [u8; 12 - EXPLICIT] {
            let zero = Nonce::new(&self.iv, 0).0;
            zero[..12 - EXPLICIT].try_into().expect("four bytes")
        }
    }
}
