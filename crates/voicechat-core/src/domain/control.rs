//! Control-plane message types (spec §3.1).
//!
//! These travel over the reliable QUIC bidirectional stream, encoded as CBOR.
//! Pure data — no I/O.

use serde::{Deserialize, Serialize};

use super::identity::{
    Ed25519PublicKey, MlKemPublicKey, PeerId, PeerInfo, RoomId, SenderKeyId, X25519PublicKey,
};

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

/// Largest control message accepted (encoded CBOR), in bytes. Each message is
/// sent as a 4-byte big-endian length then the payload. Without a limit a peer
/// could announce a length of up to 4 GiB and make the receiver allocate it.
/// 1 MiB: the biggest real message is the PeerList a joining client gets,
/// and each entry is up to about 2.6 KB encoded (mostly the 1,184-byte
/// ML-KEM-768 public key, which CBOR writes as an array of small integers), so
/// this fits a room of roughly 400 peers. See `a_hundred_peer_list_fits_the_limit`.
pub const MAX_CONTROL_MSG_LEN: usize = 1024 * 1024;

/// Check a control message's announced length before allocating for it.
pub fn check_control_len(len: usize) -> anyhow::Result<()> {
    if len > MAX_CONTROL_MSG_LEN {
        anyhow::bail!("Control message too large: {len} bytes (limit {MAX_CONTROL_MSG_LEN})");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------

/// Top-level control message envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlEnvelope {
    pub msg_type: u16,
    /// Optional request id for request/response correlation.
    pub request_id: Option<u32>,
    pub payload: ControlMsg,
}

// ---------------------------------------------------------------------------
// Control message variants
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMsg {
    // -- Handshake / auth --
    Hello {
        client_version: String,
        device_info: String,
    },
    Auth {
        token: String,
    },

    // -- Room membership --
    JoinRoom {
        room_id: RoomId,
        display_name: String,
        x25519_pub: X25519PublicKey,
        mlkem_pub: MlKemPublicKey,
        ed25519_pub: Ed25519PublicKey,
    },
    PeerList {
        /// The server-assigned PeerId for the joining client.
        your_peer_id: PeerId,
        peers: Vec<PeerInfo>,
    },
    PeerJoined {
        peer: PeerInfo,
    },
    PeerLeft {
        peer_id: PeerId,
    },

    // -- E2EE key management --
    KeyDistribute {
        room_id: RoomId,
        sender_id: PeerId,
        sender_key_id: SenderKeyId,
        /// Algorithm identifier, e.g. "ChaCha20Poly1305"
        algo: String,
        sealed_keys: Vec<SealedKeyEntry>,
        /// Optional Ed25519 signature over the message.
        signature: Option<Vec<u8>>,
    },
    KeyRotate {
        room_id: RoomId,
        sender_id: PeerId,
        new_sender_key_id: SenderKeyId,
        sealed_keys: Vec<SealedKeyEntry>,
        signature: Option<Vec<u8>>,
    },

    // -- Media control --
    VideoKeyframeRequest {
        target_sender_id: PeerId,
        ssrc: u32,
    },

    // -- Stats --
    StatsReport {
        rtt_ms: u32,
        loss: f32,
        jitter_ms: f32,
        bitrate_in: u64,
        bitrate_out: u64,
    },

    // -- Receiver report (sent by receiver → SFU → original sender) --
    ReceiverReport {
        /// The peer whose media this report describes.
        target_sender_id: PeerId,
        /// Fraction of expected frames that were lost (0.0 – 1.0).
        loss_fraction: f32,
        /// Inter-arrival jitter in milliseconds.
        jitter_ms: f32,
        /// Current jitter buffer depth (frames).
        buffer_depth: u16,
    },
}

// ---------------------------------------------------------------------------
// Sub-types
// ---------------------------------------------------------------------------

/// One entry inside `KeyDistribute.sealed_keys` / `KeyRotate.sealed_keys`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedKeyEntry {
    pub recipient_id: PeerId,
    /// First 8–32 bytes of the recipient X25519 public key (for mismatch detection).
    pub recipient_x25519_fingerprint: Vec<u8>,
    /// The sender secret, sealed (encrypted) to the recipient's X25519 public key.
    pub sealed_sender_secret: Vec<u8>,
}

// ---------------------------------------------------------------------------
// msg_type constants (mirrored for ControlEnvelope.msg_type)
// ---------------------------------------------------------------------------

impl ControlMsg {
    pub fn msg_type_id(&self) -> u16 {
        match self {
            Self::Hello { .. } => 0x01,
            Self::Auth { .. } => 0x02,
            Self::JoinRoom { .. } => 0x10,
            Self::PeerList { .. } => 0x11,
            Self::PeerJoined { .. } => 0x12,
            Self::PeerLeft { .. } => 0x13,
            Self::KeyDistribute { .. } => 0x20,
            Self::KeyRotate { .. } => 0x21,
            Self::VideoKeyframeRequest { .. } => 0x30,
            Self::StatsReport { .. } => 0x40,
            Self::ReceiverReport { .. } => 0x41,
        }
    }
}

#[cfg(test)]
mod framing_tests {
    use super::*;

    #[test]
    fn rejects_oversized_control_messages() {
        assert!(check_control_len(0).is_ok());
        assert!(check_control_len(MAX_CONTROL_MSG_LEN).is_ok());
        assert!(check_control_len(MAX_CONTROL_MSG_LEN + 1).is_err());
        assert!(check_control_len(u32::MAX as usize).is_err());
    }

    /// The limit must leave room for a big room's PeerList. Worst case: every
    /// key byte >= 24 (CBOR encodes those in two bytes) and long names.
    #[test]
    fn a_hundred_peer_list_fits_the_limit() {
        // (At 256 KiB, this failed: 100 peers encode to about 262,600 bytes.)
        let peer = |i: u64| PeerInfo {
            peer_id: PeerId(i),
            display_name: "x".repeat(64),
            x25519_pub: X25519PublicKey([0xAB; 32]),
            mlkem_pub: MlKemPublicKey(vec![0xAB; 1184]),
            ed25519_pub: Ed25519PublicKey([0xAB; 32]),
        };
        let one = serde_cbor::to_vec(&ControlMsg::PeerList {
            your_peer_id: PeerId(0),
            peers: vec![peer(1)],
        })
        .unwrap()
        .len();
        let hundred = serde_cbor::to_vec(&ControlMsg::PeerList {
            your_peer_id: PeerId(0),
            peers: (1..=100).map(peer).collect(),
        })
        .unwrap()
        .len();
        println!("PeerList: 1 peer = {one} bytes, 100 peers = {hundred} bytes");
        assert!(
            check_control_len(hundred).is_ok(),
            "100 peers = {hundred} bytes"
        );
    }
}
