//! Reassembly of fragmented inner IP datagrams (RFC 791, RFC 8200 §4.5,
//! RFC 5722). The relay forwards each fragment as its own AMT Data message.

use std::collections::VecDeque;
use std::net::IpAddr;

use crate::subscription::inner_packet::{self, Fragment, IpPacket};

/// Concurrent reassemblies; the oldest is evicted past this.
const MAX_REASSEMBLIES: usize = 64;
/// The data is live: a datagram still incomplete after this is lost, not late.
const TIMEOUT_MS: u64 = 2_000;
/// A UDP length field is 16 bits; no fragment may extend a datagram past it.
const MAX_BYTES: usize = 0xffff;
/// 64 x 1480 B covers a 65,535 B datagram at a 1500 B MTU, and bounds the
/// per-fragment overlap scan.
const MAX_FRAGMENTS: usize = 64;

struct Part {
    offset: usize,
    last: bool,
    bytes: Vec<u8>,
}

struct Entry {
    key: (IpAddr, IpAddr, u32),
    started_at_ms: u64,
    parts: Vec<Part>,
    /// Bytes held. Parts never overlap, so this equals `end` exactly when the
    /// datagram is complete.
    held: usize,
    end: Option<usize>,
    /// Known from the offset-0 fragment.
    protocol: Option<u8>,
}

/// Running totals of inner-fragment handling; a discard emits no event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReassemblyStats {
    pub fragments_received: u64,
    pub datagrams_reassembled: u64,
    /// Incomplete datagrams expired. Counted when a later fragment arrives.
    pub reassemblies_timed_out: u64,
    /// Fragments discarded for malformation, overlap or inconsistency (with
    /// their whole datagram) or a reassembly bound.
    pub fragments_dropped: u64,
    /// Complete datagrams discarded for a wrong UDP checksum.
    pub bad_checksum: u64,
}

/// Incomplete datagrams, in start order.
#[derive(Default)]
pub(crate) struct Reassembler {
    entries: VecDeque<Entry>,
    pub(crate) stats: ReassemblyStats,
}

impl Reassembler {
    /// Add one fragment; returns the upper-layer protocol and payload once the
    /// datagram is complete. An overlapping or inconsistent fragment discards
    /// the whole datagram; an exact duplicate is ignored.
    ///
    /// A reassembled UDP datagram must pass its checksum: a reused ID can
    /// splice two datagrams, and callers never see the UDP header.
    pub(crate) fn push(
        &mut self,
        ip: &IpPacket<'_>,
        fragment: Fragment,
        now_ms: u64,
    ) -> Option<(u8, Vec<u8>)> {
        while self
            .entries
            .front()
            .is_some_and(|e| now_ms.saturating_sub(e.started_at_ms) >= TIMEOUT_MS)
        {
            self.entries.pop_front();
            self.stats.reassemblies_timed_out += 1;
        }
        self.stats.fragments_received += 1;

        let key = (ip.src, ip.dst, fragment.id);
        let found = self.entries.iter().position(|e| e.key == key);
        let Fragment { offset, more, .. } = fragment;
        let end = offset + ip.payload.len();
        // Malformed on its own: never let it start a reassembly or evict one.
        // Every fragment but the last carries a multiple of 8 bytes.
        if ip.payload.is_empty() || (more && !ip.payload.len().is_multiple_of(8)) || end > MAX_BYTES
        {
            let held = found.and_then(|i| self.entries.remove(i));
            self.stats.fragments_dropped += held.map_or(0, |e| e.parts.len() as u64) + 1;
            return None;
        }
        let i = found.unwrap_or_else(|| {
            if self.entries.len() >= MAX_REASSEMBLIES {
                let oldest = self.entries.pop_front();
                self.stats.fragments_dropped += oldest.map_or(0, |e| e.parts.len() as u64);
            }
            self.entries.push_back(Entry {
                key,
                started_at_ms: now_ms,
                parts: Vec::new(),
                held: 0,
                end: None,
                protocol: None,
            });
            self.entries.len() - 1
        });

        let entry = &mut self.entries[i];
        if entry
            .parts
            .iter()
            .any(|p| p.offset == offset && p.last != more && p.bytes == ip.payload)
        {
            return None;
        }
        let past_the_end = if more {
            entry.end.is_some_and(|known| end > known)
        } else {
            entry.end.is_some()
                || entry
                    .parts
                    .iter()
                    .any(|p| p.offset + p.bytes.len() > offset)
        };
        let overlaps = entry
            .parts
            .iter()
            .any(|p| offset < p.offset + p.bytes.len() && p.offset < end);
        if entry.parts.len() >= MAX_FRAGMENTS || past_the_end || overlaps {
            self.stats.fragments_dropped += entry.parts.len() as u64 + 1;
            self.entries.remove(i);
            return None;
        }

        entry.parts.push(Part {
            offset,
            last: !more,
            bytes: ip.payload.to_vec(),
        });
        entry.held += ip.payload.len();
        if !more {
            entry.end = Some(end);
        }
        entry.protocol = entry.protocol.or(ip.protocol);
        if entry.end != Some(entry.held) {
            return None;
        }

        let entry = self.entries.remove(i)?;
        let mut datagram = vec![0; entry.held];
        for p in entry.parts {
            datagram[p.offset..p.offset + p.bytes.len()].copy_from_slice(&p.bytes);
        }
        let protocol = entry.protocol?;
        if protocol == inner_packet::IP_PROTOCOL_UDP
            && !inner_packet::udp_checksum_ok(ip.src, ip.dst, &datagram)
        {
            self.stats.bad_checksum += 1;
            return None;
        }
        self.stats.datagrams_reassembled += 1;
        Some((protocol, datagram))
    }
}
