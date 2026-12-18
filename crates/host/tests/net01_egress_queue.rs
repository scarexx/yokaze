//! Safe native contract and loopback test; no running service or external peer.

#[path = "../src/network/egress_queue.rs"]
mod egress_queue;

use egress_queue::{EgressQueue, FlowId, Occupancy, PACKET_LIMIT, Policy, Unadmitted};
use std::{net::UdpSocket, time::Duration};

const MTU: usize = 1280;
const BULK: FlowId = FlowId(1);
const INTERACTIVE: FlowId = FlowId(2);

fn packet(len: usize, tag: u8) -> Vec<u8> {
    vec![tag; len]
}

#[test]
fn fifo_is_default_and_preserves_cross_flow_arrival() {
    assert_eq!(Policy::default(), Policy::Fifo);
    let mut q = EgressQueue::new(MTU, Policy::default()).unwrap();
    q.offer(BULK, packet(900, 1)).unwrap();
    q.offer(BULK, packet(900, 2)).unwrap();
    q.offer(INTERACTIVE, packet(100, 3)).unwrap();
    assert_eq!(q.take(), Some((BULK, packet(900, 1))));
    assert_eq!(q.take(), Some((BULK, packet(900, 2))));
    assert_eq!(q.take(), Some((INTERACTIVE, packet(100, 3))));
    assert_eq!(q.take(), None);
}

#[test]
fn each_policy_shares_admission_and_original_full_packet() {
    for policy in [Policy::Fifo, Policy::FairByBytes] {
        let mut q = EgressQueue::new(MTU, policy).unwrap();
        assert_eq!(PACKET_LIMIT, 32);
        for n in 0..PACKET_LIMIT {
            q.offer(BULK, packet(MTU, n as u8)).unwrap();
        }
        assert_eq!(
            q.occupancy(),
            Occupancy {
                packets: 32,
                bytes: 32 * MTU
            },
        );
        let voice = packet(128, 255);
        let returned = match q.offer(INTERACTIVE, voice.clone()) {
            Err(Unadmitted::Full(retry)) => retry,
            other => panic!("expected ordinary backpressure: {other:?}"),
        };
        assert_eq!(returned, voice);
        assert_eq!(q.take(), Some((BULK, packet(MTU, 0))));
        q.offer(INTERACTIVE, returned).unwrap();
        assert_eq!(
            q.occupancy(),
            Occupancy {
                packets: 32,
                bytes: 31 * MTU + 128
            },
        );
        q.finish_input();
        let mut bulk_order = Vec::new();
        let mut voice_seen = 0;
        while let Some((flow, p)) = q.take() {
            if flow == BULK {
                bulk_order.push(p[0]);
            } else {
                assert_eq!(p, voice);
                voice_seen += 1;
            }
        }
        assert_eq!(bulk_order, (1..32).collect::<Vec<u8>>());
        assert_eq!(voice_seen, 1);
        assert_eq!(q.occupancy(), Occupancy::default());
    }
}

#[test]
fn invalid_size_never_uses_queue_credit() {
    assert!(EgressQueue::<Vec<u8>>::new(1279, Policy::default()).is_none());
    assert!(EgressQueue::<Vec<u8>>::new(9001, Policy::default()).is_none());
    let mut q = EgressQueue::new(9000, Policy::default()).unwrap();
    assert_eq!(q.offer(BULK, vec![]), Err(Unadmitted::InvalidSize(vec![])));
    let oversize = packet(9001, 1);
    assert_eq!(
        q.offer(BULK, oversize.clone()),
        Err(Unadmitted::InvalidSize(oversize)),
    );
    assert_eq!(q.occupancy(), Occupancy::default());
    q.offer(BULK, packet(9000, 2)).unwrap();
    assert_eq!(q.take(), Some((BULK, packet(9000, 2))));
}

#[test]
fn equal_tags_keep_admission_order_and_one_busy_flow_is_never_reordered() {
    let mut q = EgressQueue::new(MTU, Policy::FairByBytes).unwrap();
    let c = FlowId(3);
    for n in 0..8 {
        for id in [c, BULK, INTERACTIVE] {
            q.offer(id, packet(120, n)).unwrap();
        }
    }
    for n in 0..8 {
        for id in [c, BULK, INTERACTIVE] {
            assert_eq!(q.take(), Some((id, packet(120, n))));
        }
    }
    assert_eq!(q.take(), None);
}

#[test]
fn graceful_drain_and_cancel_are_two_distinct_irreversible_paths() {
    let mut q = EgressQueue::new(MTU, Policy::FairByBytes).unwrap();
    q.offer(BULK, packet(700, 1)).unwrap();
    q.offer(INTERACTIVE, packet(200, 2)).unwrap();
    q.finish_input();
    q.finish_input();
    assert_eq!(
        q.offer(BULK, packet(80, 3)),
        Err(Unadmitted::NotOpen(packet(80, 3)))
    );
    // The caller already owns the dequeued packet. Only pending credits cancel.
    let in_flight = q.take().unwrap();
    assert_eq!(in_flight, (INTERACTIVE, packet(200, 2)));
    assert_eq!(
        q.cancel(),
        Occupancy {
            packets: 1,
            bytes: 700
        }
    );
    q.finish_input();
    assert_eq!(q.take(), None);
    assert_eq!(q.cancel(), Occupancy::default());
    assert_eq!(
        q.offer(BULK, packet(80, 4)),
        Err(Unadmitted::NotOpen(packet(80, 4)))
    );
}

#[test]
fn churn_preserves_order_and_releases_all_credit() {
    for policy in [Policy::Fifo, Policy::FairByBytes] {
        let mut q = EgressQueue::new(MTU, policy).unwrap();
        let mut expected =
            std::collections::BTreeMap::<u64, std::collections::VecDeque<u16>>::new();
        let observe = |taken: Option<(FlowId, Vec<u8>)>,
                       expected: &mut std::collections::BTreeMap<
            u64,
            std::collections::VecDeque<u16>,
        >| {
            let (flow, bytes) = taken.unwrap();
            assert_eq!(
                expected.get_mut(&flow.0).unwrap().pop_front(),
                Some(u16::from_le_bytes([bytes[0], bytes[1]]))
            );
        };
        for n in 0u16..600 {
            let id = FlowId((u64::from(n) * 39) % 67);
            let mut p = packet(64 + usize::from(n) % 1150, 42);
            p[..2].copy_from_slice(&n.to_le_bytes());
            if q.occupancy().packets == PACKET_LIMIT {
                observe(q.take(), &mut expected);
            }
            q.offer(id, p).unwrap();
            expected.entry(id.0).or_default().push_back(n);
            assert!(q.occupancy().packets <= PACKET_LIMIT);
            assert!(q.occupancy().bytes <= PACKET_LIMIT * MTU);
            if n % 3 == 0 {
                observe(q.take(), &mut expected);
            }
        }
        q.finish_input();
        while q.occupancy().packets != 0 {
            observe(q.take(), &mut expected);
        }
        assert!(expected.values().all(|f| f.is_empty()));
        assert_eq!(q.occupancy(), Occupancy::default());
        assert_eq!(q.take(), None);
    }
}

#[test]
fn local_udp_sink_sees_selected_packets_exactly_and_in_flow_order() {
    let src = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dst = UdpSocket::bind("127.0.0.1:0").unwrap();
    src.connect(dst.local_addr().unwrap()).unwrap();
    dst.connect(src.local_addr().unwrap()).unwrap();
    dst.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    for (policy, expected) in [
        (Policy::Fifo, vec![1, 2, 3, 4, 5]),
        (Policy::FairByBytes, vec![4, 5, 1, 2, 3]),
    ] {
        let mut q = EgressQueue::new(MTU, policy).unwrap();
        for tag in 1..=3 {
            q.offer(BULK, packet(1200, tag)).unwrap();
        }
        for tag in 4..=5 {
            q.offer(INTERACTIVE, packet(128, tag)).unwrap();
        }
        q.finish_input();
        let mut read = [0; MTU];
        let mut observed = Vec::new();
        while let Some((_, frame)) = q.take() {
            assert_eq!(src.send(&frame).unwrap(), frame.len());
            let n = dst.recv(&mut read).unwrap();
            assert_eq!(&read[..n], frame.as_slice());
            observed.push(read[0]);
        }
        assert_eq!(observed, expected);
        assert_eq!(q.occupancy(), Occupancy::default());
    }
}
