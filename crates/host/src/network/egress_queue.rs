//! Bounded packet ordering for the inline AWG actor’s already-ready batch.
//! A source with a trusted, stable flow ID must own admission and cancellation.
//! No packet parsing, timer, pacing, transport I/O or network policy belongs here.

use std::collections::VecDeque;

/// Mirrors the current stack egress packet credit. Do not stack these queues.
pub const PACKET_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Policy {
    #[default]
    Fifo,
    FairByBytes,
}

/// An internal flow identity, not an address or a user-supplied priority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FlowId(pub u64);

#[allow(dead_code)] // Contract API verified by tests/net01_egress_queue.rs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Occupancy {
    pub packets: usize,
    pub bytes: usize,
}

/// Unadmitted payload stays with the caller, even on a full queue.
#[derive(Debug, Eq, PartialEq)]
pub enum Unadmitted<T> {
    Full(T),
    NotOpen(T),
    InvalidSize(T),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Open,
    Drain,
    #[allow(dead_code)] // Constructed via cancel() in tests/net01_egress_queue.rs.
    Cancelled,
}

struct Pending<T> {
    flow: FlowId,
    packet: T,
    bytes: usize,
    finish: u64,
}

/// Equal-weight self-clocked byte scheduling across accepted UDP packets.
///
/// Fair mode changes dequeue order only; both policies share admission, with no
/// per-flow reservation. At most 32 entries are inspected, and no idle flow IDs
/// or second packet queue are retained. An actor must serialize all calls.
pub struct EgressQueue<T> {
    pending: VecDeque<Pending<T>>,
    policy: Policy,
    mtu: usize,
    bytes: usize,
    clock: u64,
    state: State,
}

impl<T: AsRef<[u8]>> EgressQueue<T> {
    /// Uses the same MTU range as the app's userspace stack. The maximum payload
    /// bytes held are PACKET_LIMIT * mtu; every item is an owned raw IP packet.
    pub fn new(mtu: usize, policy: Policy) -> Option<Self> {
        (1280..=9000).contains(&mtu).then(|| Self {
            pending: VecDeque::with_capacity(PACKET_LIMIT),
            policy,
            mtu,
            bytes: 0,
            clock: 0,
            state: State::Open,
        })
    }

    /// A fragment or unknown transport cannot be safely assigned a flow.
    /// Preserve the order of the entire ready batch, including prior offers.
    #[allow(dead_code)] // Used by network/awg.rs; file is also included via #[path] in tests/net01_egress_queue.rs.
    pub(super) fn preserve_order(&mut self) {
        self.policy = Policy::Fifo;
    }

    #[allow(dead_code)] // Contract API verified by tests/net01_egress_queue.rs.
    pub fn occupancy(&self) -> Occupancy {
        Occupancy {
            packets: self.pending.len(),
            bytes: self.bytes,
        }
    }

    pub fn offer(&mut self, flow: FlowId, packet: T) -> Result<(), Unadmitted<T>> {
        if self.state != State::Open {
            return Err(Unadmitted::NotOpen(packet));
        }
        let bytes = packet.as_ref().len();
        if bytes == 0 || bytes > self.mtu {
            return Err(Unadmitted::InvalidSize(packet));
        }
        if self.pending.len() >= PACKET_LIMIT || bytes > PACKET_LIMIT * self.mtu - self.bytes {
            return Err(Unadmitted::Full(packet));
        }
        let finish = match self.policy {
            Policy::Fifo => 0,
            Policy::FairByBytes => self.finish_tag(flow, bytes),
        };
        self.pending.push_back(Pending {
            flow,
            packet,
            bytes,
            finish,
        });
        self.bytes += bytes;
        Ok(())
    }

    fn finish_tag(&mut self, flow: FlowId, bytes: usize) -> u64 {
        let last = self
            .pending
            .iter()
            .rev()
            .find(|entry| entry.flow == flow)
            .map_or(self.clock, |entry| entry.finish);
        let cost = bytes as u64;
        if let Some(finish) = last.checked_add(cost) {
            return finish;
        }
        // Long-lived nonempty queue: shift all tags together. The remaining
        // distance from the clock is bounded by the queued bytes.
        let base = std::mem::take(&mut self.clock);
        for entry in &mut self.pending {
            entry.finish -= base;
        }
        last - base + cost
    }

    /// Dequeues one admitted packet. Do not call until the downstream owns a
    /// credit; the actual network write and its lifetime belong to the caller.
    pub fn take(&mut self) -> Option<(FlowId, T)> {
        let pending = match self.policy {
            Policy::Fifo => self.pending.pop_front()?,
            Policy::FairByBytes => {
                let (index, _) = self
                    .pending
                    .iter()
                    .enumerate()
                    .min_by_key(|(index, entry)| (entry.finish, *index))?;
                let next = self.pending.remove(index)?;
                self.clock = next.finish;
                next
            }
        };
        self.bytes -= pending.bytes;
        if self.pending.is_empty() {
            self.clock = 0;
        }
        Some((pending.flow, pending.packet))
    }

    /// Begins a normal drain: refuse all new packets, retain accepted order.
    pub fn finish_input(&mut self) {
        if self.state == State::Open {
            self.state = State::Drain;
        }
    }

    /// Cancel, not drain: return the count actually discarded, and emit no
    /// remaining packets. Idempotent. Does not affect an in-flight send.
    #[allow(dead_code)] // Contract API verified by tests/net01_egress_queue.rs.
    pub fn cancel(&mut self) -> Occupancy {
        self.state = State::Cancelled;
        let discarded = self.occupancy();
        self.pending.clear();
        self.bytes = 0;
        self.clock = 0;
        discarded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebases_long_lived_tags_without_changing_selection() {
        let mut q = EgressQueue::new(1280, Policy::FairByBytes).unwrap();
        q.clock = u64::MAX - 250;
        let a = FlowId(1);
        let b = FlowId(2);
        q.offer(a, vec![1; 128]).unwrap();
        q.offer(b, vec![2; 64]).unwrap();
        q.offer(a, vec![3; 128]).unwrap();
        assert_eq!(q.take(), Some((b, vec![2; 64])));
        assert_eq!(q.take(), Some((a, vec![1; 128])));
        assert_eq!(q.take(), Some((a, vec![3; 128])));
        assert_eq!(q.clock, 0);
    }
}
