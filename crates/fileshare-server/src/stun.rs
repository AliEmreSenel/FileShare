//! Minimal RFC 5389 STUN Binding server over UDP.

use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const MAX_STUN_PACKET: usize = 2048;

/// Parse a STUN packet and build an RFC 5389 Binding Success Response if valid.
/// Non-STUN or unsupported packets return `None` without panicking.
pub fn handle_stun_packet(packet: &[u8], src: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() < 20 || packet.len() > MAX_STUN_PACKET {
        return None;
    }
    // RFC 5389: top 2 bits of STUN message type must be zero.
    if (packet[0] & 0xC0) != 0 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_REQUEST {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !msg_len.is_multiple_of(4) || 20 + msg_len > packet.len() {
        return None;
    }
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return None;
    }

    // Validate attribute framing in the request (bounded scan).
    let mut off = 20usize;
    let end = 20 + msg_len;
    while off < end {
        if off + 4 > end {
            return None;
        }
        let attr_len = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
        off += 4;
        let padded = (attr_len + 3) & !3;
        if off + padded > end {
            return None;
        }
        off += padded;
    }

    let tx_id = &packet[8..20];
    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    let xport = src.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match src {
        SocketAddr::V4(v4) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x01); // IPv4 family
            attr.extend_from_slice(&xport.to_be_bytes());
            let xaddr = u32::from(*v4.ip()) ^ STUN_MAGIC_COOKIE;
            attr.extend_from_slice(&xaddr.to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x02); // IPv6 family
            attr.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(tx_id);
            let octets = v6.ip().octets();
            for i in 0..16 {
                attr.push(octets[i] ^ mask[i]);
            }
        }
    }

    let mut resp = Vec::with_capacity(20 + attr.len());
    resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    resp.extend_from_slice(tx_id);
    resp.extend_from_slice(&attr);
    Some(resp)
}

/// Run the UDP STUN Binding server until `shutdown` fires.
pub async fn run_stun_server(socket: UdpSocket, mut shutdown: watch::Receiver<bool>) {
    let mut buf = [0u8; MAX_STUN_PACKET];
    loop {
        let recv = tokio::select! {
            _ = shutdown.changed() => break,
            res = socket.recv_from(&mut buf) => res,
        };
        match recv {
            Ok((n, src)) => {
                if let Some(resp) = handle_stun_packet(&buf[..n], src) {
                    if let Err(e) = socket.send_to(&resp, src).await {
                        tracing::debug!("stun send_to {src} failed: {e}");
                    }
                }
            }
            Err(e) => {
                tracing::warn!("stun recv_from error: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn stun_ipv6_xor_mapped_address_and_malformed_inputs() {
        let tx_id: [u8; 12] = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0,
        ];
        let mut req = Vec::with_capacity(20);
        req.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        req.extend_from_slice(&tx_id);

        let v6 = Ipv6Addr::new(0x2001, 0x0db8, 0x85a3, 0, 0, 0x8a2e, 0x0370, 0x7334);
        let src = SocketAddr::from((v6, 54321));
        let resp = handle_stun_packet(&req, src).expect("valid v6 request");
        assert_eq!(resp.len(), 44);
        assert_eq!(
            u16::from_be_bytes([resp[0], resp[1]]),
            STUN_BINDING_RESPONSE
        );
        assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 24);
        assert_eq!(resp[25], 0x02); // IPv6 family

        let port = u16::from_be_bytes([resp[26], resp[27]]) ^ 0x2112;
        assert_eq!(port, 54321);

        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        mask[4..16].copy_from_slice(&tx_id);
        let mut decoded = [0u8; 16];
        for i in 0..16 {
            decoded[i] = resp[28 + i] ^ mask[i];
        }
        assert_eq!(Ipv6Addr::from(decoded), v6);

        // Reject short, bad cookie, non-zero top bits, bad attribute len, and response packets
        assert!(handle_stun_packet(&req[..19], src).is_none());
        let mut bad_cookie = req.clone();
        bad_cookie[4] ^= 0xff;
        assert!(handle_stun_packet(&bad_cookie, src).is_none());
        let mut bad_top_bits = req.clone();
        bad_top_bits[0] |= 0x80;
        assert!(handle_stun_packet(&bad_top_bits, src).is_none());
        let mut bad_len = req.clone();
        bad_len[3] = 8; // claims 8 attr bytes that aren't present
        assert!(handle_stun_packet(&bad_len, src).is_none());
        let mut is_resp = req;
        is_resp[0] = 0x01;
        assert!(handle_stun_packet(&is_resp, src).is_none());
    }
}
