//! RFC 8899 Datagram Packetization Layer Path MTU Discovery (DPLPMTUD) state machine
//! and physical-uplink MTU clamping for Yokaze tunnels.

use std::time::{Duration, Instant};

/// RFC 8200 / RFC 8899 minimum safe IPv6 path MTU (always safe fallback).
pub const BASE_PLPMTU: u16 = 1280;

/// Conservative probe ladder covering IPv6 min, LTE/mobile, PPPoE, WireGuard, and VLESS paths.
pub const PROBE_LADDER: &[u16] = &[1280, 1340, 1380, 1400, 1420, 1440];

/// Maximum number of consecutive unanswered probes per candidate size (RFC 8899 MAX_PROBES).
pub const MAX_PROBES: u8 = 3;

/// Periodic path confirmation / raise interval after `SearchComplete` (RFC 8899 PMTU_RAISE_TIMER).
pub const CONFIRMATION_TIMER: Duration = Duration::from_secs(600);

/// Cooldown after blackhole detection (`Error` state) before re-probing above `BASE_PLPMTU`.
pub const RAISE_COOLDOWN: Duration = Duration::from_secs(60);

/// Consecutive oversized (> `BASE_PLPMTU`) packet losses before declaring a PMTU blackhole.
pub const BLACKHOLE_THRESHOLD: u8 = 3;

/// Typical encapsulation overhead for VLESS/TLS/TCP over IPv4/IPv6.
pub const VLESS_OVERHEAD: u16 = 60;

/// Typical encapsulation overhead for WireGuard / AmneziaWG (IPv6 40 + UDP 8 + WG 32).
pub const WIREGUARD_OVERHEAD: u16 = 80;

/// Standard Ethernet MTU fallback when the physical uplink MTU cannot be queried.
const DEFAULT_UPLINK_MTU: u32 = 1500;

/// RFC 8899 DPLPMTUD state machine phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmtuState {
    /// Confirmed at `BASE_PLPMTU`; ready to begin upward search.
    Base,
    /// Actively probing a candidate size above the currently confirmed PLPMTU.
    Searching,
    /// Converged on the highest working PLPMTU below the ceiling until `CONFIRMATION_TIMER`.
    SearchComplete,
    /// Path blackhole detected; clamped to `BASE_PLPMTU` until `RAISE_COOLDOWN` elapses.
    Error,
}

/// Computes a safe tunnel MTU clamped against the actual physical uplink interface MTU
/// minus tunnel encapsulation overhead.
///
/// Never returns less than [`BASE_PLPMTU`] (1280) so IPv6 and modern TLS/QUIC traffic remain valid,
/// and never exceeds `uplink_mtu - encapsulation_overhead` when the physical uplink MTU is known.
pub fn effective_tunnel_mtu(
    uplink_mtu: Option<u32>,
    encapsulation_overhead: u16,
    configured_mtu: Option<u16>,
) -> u16 {
    let physical = uplink_mtu
        .filter(|&mtu| mtu >= 576)
        .unwrap_or(DEFAULT_UPLINK_MTU);
    let uplink_cap = physical
        .saturating_sub(u32::from(encapsulation_overhead))
        .clamp(u32::from(BASE_PLPMTU), u32::from(u16::MAX)) as u16;
    let ladder_max = PROBE_LADDER.last().copied().unwrap_or(1440);

    match configured_mtu.filter(|&mtu| mtu >= BASE_PLPMTU) {
        Some(cfg) => cfg.min(uplink_cap).max(BASE_PLPMTU),
        None => uplink_cap.min(ladder_max).max(BASE_PLPMTU),
    }
}

fn build_probe_ladder(ceiling: u16) -> Vec<u16> {
    let ceiling = ceiling.max(BASE_PLPMTU);
    let mut ladder: Vec<u16> = PROBE_LADDER
        .iter()
        .copied()
        .filter(|&size| size <= ceiling)
        .collect();
    if ladder.is_empty() || ladder[0] != BASE_PLPMTU {
        ladder.insert(0, BASE_PLPMTU);
    }
    if ceiling > BASE_PLPMTU && !ladder.contains(&ceiling) {
        ladder.push(ceiling);
    }
    ladder.sort_unstable();
    ladder.dedup();
    ladder
}

/// Pure RFC 8899 DPLPMTUD state machine.
///
/// Callers drive probes via [`Self::next_probe_size`], report acknowledgements or timeouts via
/// [`Self::on_probe_acked`] / [`Self::on_probe_timeout`], feed data-plane losses and explicit
/// ICMP PTB / `WSAEMSGSIZE` signals via [`Self::on_packet_loss`] / [`Self::on_ptb_or_emsgsize`],
/// and reset on uplink/network roam via [`Self::reset_on_roam`].
#[derive(Clone, Debug)]
pub struct PmtuProber {
    state: PmtuState,
    plpmtu: u16,
    ceiling: u16,
    ladder: Vec<u16>,
    probe_idx: usize,
    probe_count: u8,
    consecutive_oversized_losses: u8,
    last_confirmed_at: Instant,
    cooldown_until: Option<Instant>,
    encapsulation_overhead: u16,
    configured_mtu: Option<u16>,
}

impl PmtuProber {
    /// Creates a new DPLPMTUD prober anchored at [`BASE_PLPMTU`] with ceiling clamped to the
    /// physical uplink MTU minus encapsulation overhead.
    pub fn new(
        uplink_mtu: Option<u32>,
        encapsulation_overhead: u16,
        configured_mtu: Option<u16>,
        now: Instant,
    ) -> Self {
        let ceiling = effective_tunnel_mtu(uplink_mtu, encapsulation_overhead, configured_mtu);
        let ladder = build_probe_ladder(ceiling);
        Self {
            state: PmtuState::Base,
            plpmtu: BASE_PLPMTU,
            ceiling,
            ladder,
            probe_idx: 0,
            probe_count: 0,
            consecutive_oversized_losses: 0,
            last_confirmed_at: now,
            cooldown_until: None,
            encapsulation_overhead,
            configured_mtu,
        }
    }

    pub fn state(&self) -> PmtuState {
        self.state
    }

    /// Currently confirmed safe Path MTU.
    pub fn current_mtu(&self) -> u16 {
        self.plpmtu
    }

    /// Maximum candidate MTU permitted by the physical uplink and configuration.
    pub fn ceiling(&self) -> u16 {
        self.ceiling
    }

    /// Candidate ladder currently active for this path.
    pub fn ladder(&self) -> &[u16] {
        &self.ladder
    }

    fn next_higher_index(&self) -> Option<usize> {
        self.ladder.iter().position(|&size| size > self.plpmtu)
    }

    /// Returns the next probe payload size to transmit at `now`, or `None` if no probe is due.
    pub fn next_probe_size(&mut self, now: Instant) -> Option<u16> {
        match self.state {
            PmtuState::Error => {
                if self.cooldown_until.is_some_and(|until| now < until) {
                    return None;
                }
                self.cooldown_until = None;
                self.state = PmtuState::Base;
                self.probe_idx = 0;
                self.probe_count = 0;
                self.start_search(now)
            }
            PmtuState::Base => self.start_search(now),
            PmtuState::Searching => {
                let candidate = *self.ladder.get(self.probe_idx)?;
                if candidate <= self.plpmtu {
                    return self.start_search(now);
                }
                if self.probe_count < MAX_PROBES {
                    self.probe_count += 1;
                    Some(candidate)
                } else {
                    self.state = PmtuState::SearchComplete;
                    self.last_confirmed_at = now;
                    self.probe_count = 0;
                    None
                }
            }
            PmtuState::SearchComplete => {
                if now.saturating_duration_since(self.last_confirmed_at) < CONFIRMATION_TIMER {
                    return None;
                }
                self.last_confirmed_at = now;
                self.start_search(now)
            }
        }
    }

    fn start_search(&mut self, now: Instant) -> Option<u16> {
        let Some(next_idx) = self.next_higher_index() else {
            self.state = PmtuState::SearchComplete;
            self.last_confirmed_at = now;
            self.probe_count = 0;
            return None;
        };
        self.state = PmtuState::Searching;
        self.probe_idx = next_idx;
        self.probe_count = 1;
        Some(self.ladder[next_idx])
    }

    /// Records acknowledgement of a probe packet of `size` bytes.
    pub fn on_probe_acked(&mut self, size: u16, now: Instant) {
        if size > self.ceiling || size < self.plpmtu {
            return;
        }
        self.plpmtu = size;
        self.consecutive_oversized_losses = 0;
        self.last_confirmed_at = now;
        self.cooldown_until = None;
        if let Some(next_idx) = self.next_higher_index() {
            self.state = PmtuState::Searching;
            self.probe_idx = next_idx;
            self.probe_count = 0;
        } else {
            self.state = PmtuState::SearchComplete;
            self.probe_count = 0;
        }
    }

    /// Records expiration of the probe timer for the in-flight candidate.
    pub fn on_probe_timeout(&mut self, now: Instant) {
        if self.state != PmtuState::Searching {
            return;
        }
        if self.probe_count >= MAX_PROBES {
            self.state = PmtuState::SearchComplete;
            self.last_confirmed_at = now;
            self.probe_count = 0;
        }
    }

    /// Records a data-plane packet loss of `packet_size` bytes.
    ///
    /// Returns `true` when [`BLACKHOLE_THRESHOLD`] consecutive losses of packets larger than
    /// [`BASE_PLPMTU`] trigger an immediate fallback to [`BASE_PLPMTU`] in [`PmtuState::Error`].
    pub fn on_packet_loss(&mut self, packet_size: u16, now: Instant) -> bool {
        if packet_size <= BASE_PLPMTU {
            return false;
        }
        self.consecutive_oversized_losses = self.consecutive_oversized_losses.saturating_add(1);
        if self.consecutive_oversized_losses >= BLACKHOLE_THRESHOLD {
            self.enter_error_fallback(now);
            return true;
        }
        false
    }

    /// Records successful delivery of a data packet, clearing consecutive oversized loss streak.
    pub fn on_packet_acked(&mut self, packet_size: u16) {
        if packet_size > BASE_PLPMTU {
            self.consecutive_oversized_losses = 0;
        }
    }

    /// Handles an explicit ICMP Packet Too Big (PTB) or Winsock `WSAEMSGSIZE` signal.
    ///
    /// Immediately clamps both `ceiling` and `plpmtu` down and returns the new effective MTU.
    pub fn on_ptb_or_emsgsize(&mut self, reported_mtu: Option<u16>, now: Instant) -> u16 {
        let clamped_ceiling = match reported_mtu {
            Some(reported) => reported
                .saturating_sub(self.encapsulation_overhead)
                .max(BASE_PLPMTU),
            None => self
                .ladder
                .iter()
                .copied()
                .rev()
                .find(|&step| step < self.plpmtu)
                .unwrap_or(BASE_PLPMTU),
        };
        self.ceiling = self.ceiling.min(clamped_ceiling).max(BASE_PLPMTU);
        self.ladder = build_probe_ladder(self.ceiling);
        if self.plpmtu > self.ceiling {
            self.plpmtu = self.ceiling;
        }
        self.consecutive_oversized_losses = 0;
        self.probe_count = 0;
        if self.plpmtu <= BASE_PLPMTU {
            self.enter_error_fallback(now);
        } else {
            self.state = PmtuState::SearchComplete;
            self.last_confirmed_at = now;
        }
        self.plpmtu
    }

    /// Resets DPLPMTUD state on physical uplink roam, DHCP renewal, or power resume.
    pub fn reset_on_roam(&mut self, new_uplink_mtu: Option<u32>, now: Instant) {
        self.ceiling = effective_tunnel_mtu(
            new_uplink_mtu,
            self.encapsulation_overhead,
            self.configured_mtu,
        );
        self.ladder = build_probe_ladder(self.ceiling);
        self.plpmtu = BASE_PLPMTU;
        self.state = PmtuState::Base;
        self.probe_idx = 0;
        self.probe_count = 0;
        self.consecutive_oversized_losses = 0;
        self.cooldown_until = None;
        self.last_confirmed_at = now;
    }

    fn enter_error_fallback(&mut self, now: Instant) {
        self.plpmtu = BASE_PLPMTU;
        self.state = PmtuState::Error;
        self.cooldown_until = Some(now + RAISE_COOLDOWN);
        self.probe_idx = 0;
        self.probe_count = 0;
        self.consecutive_oversized_losses = 0;
        self.last_confirmed_at = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ladder_converges_on_clean_ethernet_path() {
        let t0 = Instant::now();
        // VLESS over 1500 Ethernet -> ceiling 1440.
        let mut vless = PmtuProber::new(Some(1500), VLESS_OVERHEAD, None, t0);
        assert_eq!(vless.state(), PmtuState::Base);
        assert_eq!(vless.current_mtu(), BASE_PLPMTU);
        assert_eq!(vless.ceiling(), 1440);

        let mut seen = Vec::new();
        while let Some(probe) = vless.next_probe_size(t0) {
            seen.push(probe);
            vless.on_probe_acked(probe, t0);
        }
        assert_eq!(seen, vec![1340, 1380, 1400, 1420, 1440]);
        assert_eq!(vless.current_mtu(), 1440);
        assert_eq!(vless.state(), PmtuState::SearchComplete);

        // WireGuard over 1500 Ethernet -> ceiling 1420.
        let mut wg = PmtuProber::new(Some(1500), WIREGUARD_OVERHEAD, None, t0);
        assert_eq!(wg.ceiling(), 1420);
        while let Some(probe) = wg.next_probe_size(t0) {
            wg.on_probe_acked(probe, t0);
        }
        assert_eq!(wg.current_mtu(), 1420);
        assert_eq!(wg.state(), PmtuState::SearchComplete);
    }

    #[test]
    fn pppoe_and_lte_uplinks_clamp_ceiling_below_encapsulation_overhead() {
        // PPPoE (1480): VLESS -> 1420, WireGuard -> 1400.
        assert_eq!(effective_tunnel_mtu(Some(1480), VLESS_OVERHEAD, None), 1420);
        assert_eq!(
            effective_tunnel_mtu(Some(1480), WIREGUARD_OVERHEAD, Some(1420)),
            1400
        );
        // LTE (1400): VLESS -> 1340, WireGuard -> 1320 (clamped below configured 1420).
        assert_eq!(effective_tunnel_mtu(Some(1400), VLESS_OVERHEAD, None), 1340);
        assert_eq!(
            effective_tunnel_mtu(Some(1400), WIREGUARD_OVERHEAD, Some(1420)),
            1320
        );
        // Very small / degenerate uplink never drops below IPv6 BASE_PLPMTU (1280).
        assert_eq!(
            effective_tunnel_mtu(Some(1300), WIREGUARD_OVERHEAD, Some(1420)),
            BASE_PLPMTU
        );

        let t0 = Instant::now();
        let mut lte = PmtuProber::new(Some(1400), VLESS_OVERHEAD, None, t0);
        assert_eq!(lte.ceiling(), 1340);
        assert_eq!(lte.ladder(), &[1280, 1340]);
        let probe = lte.next_probe_size(t0);
        assert_eq!(probe, Some(1340));
        lte.on_probe_acked(1340, t0);
        assert_eq!(lte.current_mtu(), 1340);
        assert_eq!(lte.state(), PmtuState::SearchComplete);
        assert_eq!(lte.next_probe_size(t0), None);
    }

    #[test]
    fn stops_at_highest_working_step_after_max_probes_timeout() {
        let t0 = Instant::now();
        let mut prober = PmtuProber::new(Some(1500), VLESS_OVERHEAD, None, t0);

        // 1340 and 1380 succeed; 1400 blackholes on the path.
        assert_eq!(prober.next_probe_size(t0), Some(1340));
        prober.on_probe_acked(1340, t0);
        assert_eq!(prober.next_probe_size(t0), Some(1380));
        prober.on_probe_acked(1380, t0);

        for _ in 0..MAX_PROBES {
            assert_eq!(prober.next_probe_size(t0), Some(1400));
            prober.on_probe_timeout(t0);
        }
        assert_eq!(prober.state(), PmtuState::SearchComplete);
        assert_eq!(prober.current_mtu(), 1380);
        assert_eq!(prober.next_probe_size(t0), None);

        // After CONFIRMATION_TIMER elapses, it retries probing 1400.
        let t_later = t0 + CONFIRMATION_TIMER;
        assert_eq!(prober.next_probe_size(t_later), Some(1400));
        assert_eq!(prober.state(), PmtuState::Searching);
    }

    #[test]
    fn blackhole_detection_falls_back_immediately_to_base_with_raise_cooldown() {
        let t0 = Instant::now();
        let mut prober = PmtuProber::new(Some(1500), VLESS_OVERHEAD, None, t0);
        while let Some(probe) = prober.next_probe_size(t0) {
            prober.on_probe_acked(probe, t0);
        }
        assert_eq!(prober.current_mtu(), 1440);

        // Losses <= BASE_PLPMTU do not trigger blackhole detection.
        for _ in 0..5 {
            assert!(!prober.on_packet_loss(BASE_PLPMTU, t0));
        }
        assert_eq!(prober.current_mtu(), 1440);

        // Two oversized losses followed by an ack resets the counter.
        assert!(!prober.on_packet_loss(1400, t0));
        assert!(!prober.on_packet_loss(1400, t0));
        prober.on_packet_acked(1400);
        assert_eq!(prober.current_mtu(), 1440);

        // BLACKHOLE_THRESHOLD consecutive oversized losses -> immediate Error + BASE_PLPMTU.
        assert!(!prober.on_packet_loss(1400, t0));
        assert!(!prober.on_packet_loss(1400, t0));
        assert!(prober.on_packet_loss(1400, t0));
        assert_eq!(prober.state(), PmtuState::Error);
        assert_eq!(prober.current_mtu(), BASE_PLPMTU);

        // During cooldown, no probes are emitted.
        assert_eq!(
            prober.next_probe_size(t0 + RAISE_COOLDOWN - Duration::from_secs(1)),
            None
        );
        // Once cooldown expires, probing resumes from Base.
        let after_cooldown = t0 + RAISE_COOLDOWN;
        assert_eq!(prober.next_probe_size(after_cooldown), Some(1340));
        assert_eq!(prober.state(), PmtuState::Searching);
    }

    #[test]
    fn explicit_icmp_ptb_and_emsgsize_clamp_immediately() {
        let t0 = Instant::now();
        let mut prober = PmtuProber::new(Some(1500), VLESS_OVERHEAD, None, t0);
        while let Some(probe) = prober.next_probe_size(t0) {
            prober.on_probe_acked(probe, t0);
        }
        assert_eq!(prober.current_mtu(), 1440);

        // ICMP PTB reports next-hop MTU 1440 -> minus 60 VLESS overhead = 1380.
        let clamped = prober.on_ptb_or_emsgsize(Some(1440), t0);
        assert_eq!(clamped, 1380);
        assert_eq!(prober.current_mtu(), 1380);
        assert_eq!(prober.ceiling(), 1380);
        assert_eq!(prober.state(), PmtuState::SearchComplete);

        // WSAEMSGSIZE without explicit MTU steps down one ladder rung (1380 -> 1340).
        let stepped = prober.on_ptb_or_emsgsize(None, t0);
        assert_eq!(stepped, 1340);
        assert_eq!(prober.current_mtu(), 1340);

        // Another WSAEMSGSIZE steps down to BASE_PLPMTU and enters Error cooldown.
        let base = prober.on_ptb_or_emsgsize(None, t0);
        assert_eq!(base, BASE_PLPMTU);
        assert_eq!(prober.state(), PmtuState::Error);
        assert_eq!(prober.next_probe_size(t0), None);
    }

    #[test]
    fn reset_on_roam_recomputes_ceiling_and_restarts_from_base() {
        let t0 = Instant::now();
        let mut prober = PmtuProber::new(Some(1500), WIREGUARD_OVERHEAD, Some(1420), t0);
        while let Some(probe) = prober.next_probe_size(t0) {
            prober.on_probe_acked(probe, t0);
        }
        assert_eq!(prober.current_mtu(), 1420);

        // Trigger Error state before roaming.
        for _ in 0..BLACKHOLE_THRESHOLD {
            prober.on_packet_loss(1420, t0);
        }
        assert_eq!(prober.state(), PmtuState::Error);

        // Roam onto a 1400-MTU cellular hotspot -> clears Error/cooldown, ceiling drops to 1320.
        let t1 = t0 + Duration::from_secs(5);
        prober.reset_on_roam(Some(1400), t1);
        assert_eq!(prober.state(), PmtuState::Base);
        assert_eq!(prober.current_mtu(), BASE_PLPMTU);
        assert_eq!(prober.ceiling(), 1320);
        assert_eq!(prober.next_probe_size(t1), Some(1320));
        prober.on_probe_acked(1320, t1);
        assert_eq!(prober.current_mtu(), 1320);
        assert_eq!(prober.state(), PmtuState::SearchComplete);
    }
}
