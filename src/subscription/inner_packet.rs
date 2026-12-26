//! Parser for inner IPv4/IPv6 + UDP packets carried inside AMT MulticastData.
//!
//! Returns (src, group, src_port, dst_port, payload). Best-effort — caller
//! treats parse failure as a `Warning(MalformedInner)` event, not fatal.
//!
//! **Deliberate limitation**: of the IPv6 extension headers only Fragment is
//! walked. A packet with Hop-by-Hop, Routing, ESP, AH or Destination Options
//! returns `MalformedInner`.

use crate::error::{AmtError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
pub struct InnerPacket<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

pub(crate) const IP_PROTOCOL_UDP: u8 = 17;
const IPV6_NEXT_FRAGMENT: u8 = 44;

/// One inner IP packet: who it is from and to, and what it carries.
pub(crate) struct IpPacket<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Upper-layer protocol; unknown for a non-first IPv6 fragment.
    pub protocol: Option<u8>,
    /// `None` for a whole datagram, including an IPv6 atomic fragment (RFC 6946).
    pub fragment: Option<Fragment>,
    pub payload: &'a [u8],
}

#[derive(Clone, Copy)]
pub(crate) struct Fragment {
    pub id: u32,
    pub offset: usize,
    pub more: bool,
}

/// Parse an inner packet that is one whole datagram; a fragment is an error.
pub fn parse_inner(bytes: &[u8]) -> Result<InnerPacket<'_>> {
    let ip = parse_ip(bytes)?;
    if ip.fragment.is_some() || ip.protocol != Some(IP_PROTOCOL_UDP) {
        return Err(AmtError::MalformedInner);
    }
    parse_udp(ip.src, ip.dst, ip.payload)
}

pub(crate) fn parse_ip(bytes: &[u8]) -> Result<IpPacket<'_>> {
    match bytes.first().map(|b| b >> 4) {
        Some(4) => parse_ipv4(bytes),
        Some(6) => parse_ipv6(bytes),
        _ => Err(AmtError::MalformedInner),
    }
}

fn parse_ipv4(bytes: &[u8]) -> Result<IpPacket<'_>> {
    if bytes.len() < 20 {
        return Err(AmtError::MalformedInner);
    }
    let ihl = (bytes[0] & 0x0F) as usize * 4;
    // IP total length is authoritative; trailing bytes are not part of this datagram.
    let total_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if ihl < 20 || total_len < ihl || bytes.len() < total_len || bytes[9] != IP_PROTOCOL_UDP {
        return Err(AmtError::MalformedInner);
    }
    let field = u16::from_be_bytes([bytes[6], bytes[7]]);
    let more = field & 0x2000 != 0;
    let offset = usize::from(field & 0x1fff) * 8;
    let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    Ok(IpPacket {
        src: IpAddr::V4(src),
        dst: IpAddr::V4(dst),
        protocol: Some(IP_PROTOCOL_UDP),
        fragment: (more || offset != 0).then(|| Fragment {
            id: u32::from(u16::from_be_bytes([bytes[4], bytes[5]])),
            offset,
            more,
        }),
        payload: &bytes[ihl..total_len],
    })
}

fn parse_ipv6(bytes: &[u8]) -> Result<IpPacket<'_>> {
    if bytes.len() < 40 {
        return Err(AmtError::MalformedInner);
    }
    // IPv6 payload length is authoritative; field excludes the 40-byte fixed header.
    let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    if bytes.len() < 40 + payload_len {
        return Err(AmtError::MalformedInner);
    }
    let src_octets: [u8; 16] = bytes[8..24]
        .try_into()
        .map_err(|_| AmtError::MalformedInner)?;
    let dst_octets: [u8; 16] = bytes[24..40]
        .try_into()
        .map_err(|_| AmtError::MalformedInner)?;
    let mut ip = IpPacket {
        src: IpAddr::V6(Ipv6Addr::from(src_octets)),
        dst: IpAddr::V6(Ipv6Addr::from(dst_octets)),
        protocol: Some(bytes[6]),
        fragment: None,
        payload: &bytes[40..40 + payload_len], // trimmed to declared IPv6 boundary
    };
    if bytes[6] == IPV6_NEXT_FRAGMENT {
        if payload_len < 8 {
            return Err(AmtError::MalformedInner);
        }
        let field = u16::from_be_bytes([bytes[42], bytes[43]]);
        let more = field & 1 != 0;
        let offset = usize::from(field & 0xfff8);
        // Only the offset-0 fragment's Next Header names the fragmentable part
        // (RFC 8200 §4.5).
        ip.protocol = (offset == 0).then_some(bytes[40]);
        ip.fragment = (more || offset != 0).then(|| Fragment {
            id: u32::from_be_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]),
            offset,
            more,
        });
        ip.payload = &bytes[48..40 + payload_len];
    }
    Ok(ip)
}

/// RFC 768 / RFC 8200 §8.1 checksum. Zero means "none" over IPv4 and is invalid
/// over IPv6. A bad length passes here and is rejected by [`parse_udp`].
pub(crate) fn udp_checksum_ok(src: IpAddr, dst: IpAddr, udp: &[u8]) -> bool {
    let Some(udp) = udp
        .get(4..6)
        .and_then(|b| udp.get(..usize::from(u16::from_be_bytes([b[0], b[1]]))))
        .filter(|udp| udp.len() >= 8)
    else {
        return true;
    };
    if udp[6..8] == [0, 0] {
        return src.is_ipv4();
    }
    fn words(bytes: &[u8]) -> u64 {
        bytes
            .chunks(2)
            .map(|w| u64::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum()
    }
    let address = |ip: IpAddr| match ip {
        IpAddr::V4(a) => words(&a.octets()),
        IpAddr::V6(a) => words(&a.octets()),
    };
    // Pseudo-header: addresses, protocol, UDP length.
    let mut sum =
        address(src) + address(dst) + u64::from(IP_PROTOCOL_UDP) + udp.len() as u64 + words(udp);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Parse a whole UDP datagram carried between `src` and `dst`.
pub(crate) fn parse_udp(src: IpAddr, dst: IpAddr, udp: &[u8]) -> Result<InnerPacket<'_>> {
    if udp.len() < 8 {
        return Err(AmtError::MalformedInner);
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp.len() < udp_len {
        return Err(AmtError::MalformedInner);
    }
    Ok(InnerPacket {
        src,
        dst,
        src_port: u16::from_be_bytes([udp[0], udp[1]]),
        dst_port: u16::from_be_bytes([udp[2], udp[3]]),
        payload: &udp[8..udp_len],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_udp_packet(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let mut buf = vec![
            0x45,
            0x00, // version+IHL, ToS
            (total_len >> 8) as u8,
            total_len as u8,
            0x00,
            0x00,
            0x40,
            0x00,
            0x40, // ID, flags, frag, TTL
            17,   // protocol UDP
            0x00,
            0x00, // checksum (ignored)
        ];
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        // UDP header
        buf.extend_from_slice(&sp.to_be_bytes());
        buf.extend_from_slice(&dp.to_be_bytes());
        let udp_len = (8 + payload.len()) as u16;
        buf.extend_from_slice(&udp_len.to_be_bytes());
        buf.extend_from_slice(&[0, 0]); // checksum
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn parse_ipv4_udp_happy_path() {
        let pkt = ipv4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5004, b"hello");
        let p = parse_inner(&pkt).unwrap();
        assert_eq!(p.src, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.dst, "232.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(p.src_port, 5004);
        assert_eq!(p.dst_port, 5004);
        assert_eq!(p.payload, b"hello");
    }

    #[test]
    fn parse_truncated_returns_err() {
        let p = parse_inner(&[0x45, 0x00, 0x00]);
        assert_eq!(p, Err(AmtError::MalformedInner));
    }

    #[test]
    fn parse_non_udp_returns_err() {
        let mut pkt = ipv4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5004, b"x");
        pkt[9] = 6; // TCP
        assert_eq!(parse_inner(&pkt), Err(AmtError::MalformedInner));
    }

    #[test]
    fn parse_unknown_version_returns_err() {
        assert_eq!(parse_inner(&[0x50; 40]), Err(AmtError::MalformedInner));
    }

    #[test]
    fn parse_ipv6_udp_happy_path() {
        let mut pkt = vec![0x60, 0x00, 0x00, 0x00];
        let payload_len: u16 = 8 + 3;
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(17); // next header UDP
        pkt.push(64); // hop limit
        pkt.extend_from_slice(&[0xfd; 16]); // src
        let mut dst = vec![0xff, 0x0e];
        dst.extend_from_slice(&[0; 14]);
        pkt.extend_from_slice(&dst);
        pkt.extend_from_slice(&5004u16.to_be_bytes());
        pkt.extend_from_slice(&5005u16.to_be_bytes());
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]); // checksum
        pkt.extend_from_slice(b"abc");
        let p = parse_inner(&pkt).unwrap();
        assert_eq!(p.src_port, 5004);
        assert_eq!(p.dst_port, 5005);
        assert_eq!(p.payload, b"abc");
    }

    #[test]
    fn parse_ipv4_with_options_ihl_6() {
        // IHL = 6 (24-byte header). Insert a 4-byte option word at the end of the
        // mandatory 20-byte header so the parser must skip past it to find UDP.
        let mut pkt = ipv4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"hi");
        // Bump IHL nibble: 0x45 → 0x46
        pkt[0] = 0x46;
        // Insert 4 zero option bytes after the 20-byte fixed header (before UDP).
        let opt_pos = 20;
        for _ in 0..4 {
            pkt.insert(opt_pos, 0);
        }
        // Re-stamp total_length (bytes 2-3) — new total is original + 4.
        let new_total = (24 + 8 + 2) as u16;
        pkt[2] = (new_total >> 8) as u8;
        pkt[3] = new_total as u8;
        let p = parse_inner(&pkt).unwrap();
        assert_eq!(p.src_port, 5004);
        assert_eq!(p.dst_port, 5005);
        assert_eq!(p.payload, b"hi");
    }

    #[test]
    fn parse_ipv6_non_udp_next_header_returns_err() {
        // IPv6 Hop-by-Hop (Next Header = 0). Per the deliberate-limitation
        // doc comment, extension headers are NOT walked — the parser must
        // return MalformedInner.
        let mut pkt = vec![0x60, 0x00, 0x00, 0x00];
        let payload_len: u16 = 8 + 1;
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(0); // Next Header = Hop-by-Hop (NOT UDP)
        pkt.push(64); // hop limit
        pkt.extend_from_slice(&[0xfd; 16]);
        let mut dst = vec![0xff, 0x0e];
        dst.extend_from_slice(&[0; 14]);
        pkt.extend_from_slice(&dst);
        pkt.extend_from_slice(&5004u16.to_be_bytes());
        pkt.extend_from_slice(&5005u16.to_be_bytes());
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(0xAA);
        assert_eq!(parse_inner(&pkt), Err(AmtError::MalformedInner));
    }

    #[test]
    fn parse_ipv4_udp_zero_payload() {
        // udp_len = 8 (UDP header only, no payload). Must succeed; payload empty.
        let pkt = ipv4_udp_packet([10, 0, 0, 1], [232, 0, 0, 1], 5004, 5005, b"");
        let p = parse_inner(&pkt).unwrap();
        assert_eq!(p.payload, b"");
        assert_eq!(p.src_port, 5004);
        assert_eq!(p.dst_port, 5005);
    }
}
