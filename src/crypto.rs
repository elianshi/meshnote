use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit as AeadKeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn new_hmac(secret: &[u8]) -> HmacSha256 {
    <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key size")
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn cluster_id(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"meshnote-cluster-v1:");
    hasher.update(secret.as_bytes());
    let full = hex::encode(hasher.finalize());
    full[..16].to_string()
}

pub fn sign_beacon(
    secret: &str,
    cluster_id: &str,
    node_id: &str,
    p2p_port: u16,
    timestamp_ms: i64,
) -> String {
    let mut mac = new_hmac(secret.as_bytes());
    mac.update(b"meshnote-beacon-v1|");
    mac.update(cluster_id.as_bytes());
    mac.update(b"|");
    mac.update(node_id.as_bytes());
    mac.update(b"|");
    mac.update(p2p_port.to_string().as_bytes());
    mac.update(b"|");
    mac.update(timestamp_ms.to_string().as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_beacon(
    secret: &str,
    cluster_id: &str,
    node_id: &str,
    p2p_port: u16,
    timestamp_ms: i64,
    sig_hex: &str,
    now_ms: i64,
) -> bool {
    if (now_ms - timestamp_ms).abs() > 120_000 {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let mut mac = new_hmac(secret.as_bytes());
    mac.update(b"meshnote-beacon-v1|");
    mac.update(cluster_id.as_bytes());
    mac.update(b"|");
    mac.update(node_id.as_bytes());
    mac.update(b"|");
    mac.update(p2p_port.to_string().as_bytes());
    mac.update(b"|");
    mac.update(timestamp_ms.to_string().as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

pub fn sign_handshake(secret: &str, role_tag: &str, nonce: &[u8; 32], node_id: &str) -> String {
    let mut mac = new_hmac(secret.as_bytes());
    mac.update(b"meshnote-handshake-v1|");
    mac.update(role_tag.as_bytes());
    mac.update(b"|");
    mac.update(nonce);
    mac.update(b"|");
    mac.update(node_id.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_handshake(
    secret: &str,
    role_tag: &str,
    nonce: &[u8; 32],
    node_id: &str,
    sig_hex: &str,
) -> bool {
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let mut mac = new_hmac(secret.as_bytes());
    mac.update(b"meshnote-handshake-v1|");
    mac.update(role_tag.as_bytes());
    mac.update(b"|");
    mac.update(nonce);
    mac.update(b"|");
    mac.update(node_id.as_bytes());
    mac.verify_slice(&sig_bytes).is_ok()
}

pub struct SessionCipher {
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_counter: u64,
    recv_counter: u64,
}

impl SessionCipher {
    /// Derives directional ChaCha20-Poly1305 keys from shared secret and handshake nonces.
    pub fn new(
        secret: &str,
        client_nonce: &[u8; 32],
        server_nonce: &[u8; 32],
        is_initiator: bool,
    ) -> Result<Self> {
        let mut salt = Vec::with_capacity(64);
        salt.extend_from_slice(client_nonce);
        salt.extend_from_slice(server_nonce);

        let hk = Hkdf::<Sha256>::new(Some(&salt), secret.as_bytes());
        let mut c2s_key = [0u8; 32];
        let mut s2c_key = [0u8; 32];
        hk.expand(b"meshnote-c2s-key-v1", &mut c2s_key)
            .map_err(|_| anyhow!("HKDF expand c2s failed"))?;
        hk.expand(b"meshnote-s2c-key-v1", &mut s2c_key)
            .map_err(|_| anyhow!("HKDF expand s2c failed"))?;

        let (send_bytes, recv_bytes) = if is_initiator {
            (c2s_key, s2c_key)
        } else {
            (s2c_key, c2s_key)
        };

        let send_cipher = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(&send_bytes)
            .map_err(|_| anyhow!("invalid send key"))?;
        let recv_cipher = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(&recv_bytes)
            .map_err(|_| anyhow!("invalid recv key"))?;

        Ok(Self {
            send_cipher,
            recv_cipher,
            send_counter: 0,
            recv_counter: 0,
        })
    }

    fn make_nonce(counter: u64) -> Nonce {
        let mut bytes = [0u8; 12];
        bytes[4..12].copy_from_slice(&counter.to_le_bytes());
        *Nonce::from_slice(&bytes)
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Self::make_nonce(self.send_counter);
        self.send_counter = self
            .send_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("send nonce overflow"))?;
        self.send_cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| anyhow!("AEAD encryption failed"))
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Self::make_nonce(self.recv_counter);
        self.recv_counter = self
            .recv_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("recv nonce overflow"))?;
        self.recv_cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| anyhow!("AEAD decryption failed"))
    }
}

#[derive(Clone)]
pub struct NodeKeypair {
    signing_key: SigningKey,
    pub pubkey_hex: String,
    pub secret_hex: String,
}

impl NodeKeypair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
        Self::from_secret_bytes(&seed)
    }

    pub fn from_secret_bytes(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let secret_hex = hex::encode(seed);
        Self {
            signing_key,
            pubkey_hex,
            secret_hex,
        }
    }

    pub fn from_secret_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str.trim())?;
        if bytes.len() != 32 {
            return Err(anyhow!("invalid ed25519 secret key length"));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(Self::from_secret_bytes(&seed))
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(message);
        hex::encode(sig.to_bytes())
    }
}

pub fn verify_ed25519_hex(pubkey_hex: &str, message: &[u8], sig_hex: &str) -> bool {
    let Ok(pk_bytes) = hex::decode(pubkey_hex.trim()) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(pk_arr): std::result::Result<[u8; 32], _> = pk_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): std::result::Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key.verify(message, &sig).is_ok()
}
