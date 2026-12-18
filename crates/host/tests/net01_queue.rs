//! NET-01: drive the production userspace Netstack with in-memory IP packets.
//! No native socket, TUN adapter, WireGuard/AWG carrier, or network side effects.

use bytes::Bytes;
use serde_json::json;
use std::{
    collections::BTreeSet,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use xray_core_rs::xray_wireguard::{Netstack, NetstackPackets, UdpSession, udp_queue_drops};

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 3);
const DATA: u16 = 19_324;
const BARRIER: u16 = 19_325;
// These are explicit baseline expectations, not changes to the production limits.
const SESSION_RX: usize = 128;
const PACKET_EGRESS: usize = 32;
const STACK_TX: usize = 64;
const DEADLINE: Duration = Duration::from_secs(10);

fn payload(sequence: usize) -> [u8; 48] {
    let mut bytes = [0x71; 48];
    bytes[..4].copy_from_slice(&(sequence as u32).to_be_bytes());
    bytes
}

fn verify_payload(bytes: &[u8]) -> usize {
    assert_eq!(bytes.len(), 48);
    let sequence = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    assert_eq!(bytes, payload(sequence));
    sequence
}

fn udp_reply(peer_port: u16, local_port: u16, sequence: usize) -> Bytes {
    let payload = payload(sequence);
    let mut packet = vec![0u8; 28 + payload.len()];
    let len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&PEER.octets());
    packet[16..20].copy_from_slice(&LOCAL.octets());
    let mut sum = packet[..20]
        .chunks_exact(2)
        .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    packet[20..22].copy_from_slice(&peer_port.to_be_bytes());
    packet[22..24].copy_from_slice(&local_port.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    // IPv4 UDP allows a zero checksum. The IP header checksum above is real.
    packet[28..].copy_from_slice(&payload);
    Bytes::from(packet)
}

async fn open(stack: &Netstack, packets: &mut NetstackPackets, port: u16) -> (UdpSession, u16) {
    let session = stack
        .open_udp(SocketAddr::new(IpAddr::V4(PEER), port))
        .await
        .unwrap();
    session.send(&payload(0)).await.unwrap();
    let request = packets.outgoing.recv().await.unwrap();
    assert_eq!(&request[12..16], &LOCAL.octets());
    assert_eq!(&request[16..20], &PEER.octets());
    assert_eq!(
        u16::from_be_bytes(request[22..24].try_into().unwrap()),
        port
    );
    assert_eq!(verify_payload(&request[28..]), 0);
    (
        session,
        u16::from_be_bytes(request[20..22].try_into().unwrap()),
    )
}

fn drop_delta(before: (u64, u64), after: (u64, u64)) -> (u64, u64) {
    (
        after.0.checked_sub(before.0).unwrap(),
        after.1.checked_sub(before.1).unwrap(),
    )
}

async fn run_fixture() -> serde_json::Value {
    let (stack, mut packets) = Netstack::start(vec![IpAddr::V4(LOCAL)], 1400).unwrap();
    let (session, data_port) = open(&stack, &mut packets, DATA).await;
    let (barrier, barrier_port) = open(&stack, &mut packets, BARRIER).await;
    let before_control = udp_queue_drops();
    let ordered = [0, 2, 1, 3, 3, 4];
    for seq in ordered {
        packets
            .incoming
            .send(udp_reply(DATA, data_port, seq))
            .await
            .unwrap();
    }
    let mut received = Vec::new();
    for _ in 0..ordered.len() {
        received.push(verify_payload(&session.recv().await.unwrap()));
    }
    assert_eq!(received, ordered);
    assert_eq!(
        received.into_iter().collect::<BTreeSet<_>>(),
        (0..5).collect()
    );
    assert_eq!(drop_delta(before_control, udp_queue_drops()), (0, 0));

    const RX_EXCESS: usize = 35;
    let before_rx = udp_queue_drops();
    // No receive() on session while filling it. A different flow's sentinel
    // reaches its application through the same FIFO ingress only after the batch.
    for seq in 0..SESSION_RX + RX_EXCESS {
        packets
            .incoming
            .send(udp_reply(DATA, data_port, seq))
            .await
            .unwrap();
    }
    packets
        .incoming
        .send(udp_reply(BARRIER, barrier_port, 0))
        .await
        .unwrap();
    assert_eq!(verify_payload(&barrier.recv().await.unwrap()), 0);
    assert_eq!(
        drop_delta(before_rx, udp_queue_drops()),
        (RX_EXCESS as u64, 0)
    );
    for expected in 0..SESSION_RX {
        assert_eq!(verify_payload(&session.recv().await.unwrap()), expected);
    }
    packets
        .incoming
        .send(udp_reply(DATA, data_port, SESSION_RX + RX_EXCESS))
        .await
        .unwrap();
    assert_eq!(
        verify_payload(&session.recv().await.unwrap()),
        SESSION_RX + RX_EXCESS
    );

    const TX_EXCESS: usize = 15;
    const TX_ACCEPTED: usize = PACKET_EGRESS + STACK_TX;
    let before_tx = udp_queue_drops();
    // Stop reading NetstackPackets::outgoing. The 32-slot egress and the
    // smoltcp socket's 64-slot TX ring fill; best-effort send() still acks.
    for seq in 0..TX_ACCEPTED + TX_EXCESS {
        session.send(&payload(seq)).await.unwrap();
    }
    assert_eq!(
        drop_delta(before_tx, udp_queue_drops()),
        (0, TX_EXCESS as u64)
    );
    for expected in 0..TX_ACCEPTED {
        let packet = packets.outgoing.recv().await.unwrap();
        assert_eq!(verify_payload(&packet[28..]), expected);
    }
    session
        .send(&payload(TX_ACCEPTED + TX_EXCESS))
        .await
        .unwrap();
    let after_drain = packets.outgoing.recv().await.unwrap();
    assert_eq!(verify_payload(&after_drain[28..]), TX_ACCEPTED + TX_EXCESS);
    assert_eq!(
        drop_delta(before_tx, udp_queue_drops()),
        (0, TX_EXCESS as u64)
    );

    // Cancellation must wake a blocked reader, not leak the stack task.
    let (polling, waiting) = tokio::sync::oneshot::channel();
    let reader = async {
        let receive = session.recv();
        tokio::pin!(receive);
        tokio::select! {
            biased;
            first = &mut receive => panic!("empty session produced {first:?} before shutdown"),
            _ = std::future::ready(()) => {}
        }
        polling.send(()).unwrap();
        receive.await
    };
    let stop = async {
        waiting.await.unwrap();
        stack.shutdown().await;
    };
    let (closed, ()) = tokio::join!(reader, stop);
    assert!(matches!(
        closed,
        Err(xray_core_rs::xray_wireguard::Error::Closed)
    ));
    assert!(!stack.is_live());
    assert!(packets.outgoing.recv().await.is_none());

    json!({
        "schema": "yokaze.net01.netstack.v1",
        "backend": "production xray-wireguard userspace Netstack / raw in-memory IP packets",
        "no_native_sockets": true,
        "control": {"submissions": 6, "unique": 5, "duplicates": 1, "out_of_order": 1,
            "missing_unique_ids": 0, "rx_full_delta": 0, "tx_full_delta": 0},
        "rx_barrier": {"submitted": SESSION_RX + RX_EXCESS, "unique_received": SESSION_RX,
            "missing": RX_EXCESS, "rx_full_delta": RX_EXCESS, "tx_full_delta": 0},
        "tx_barrier": {"submitted": TX_ACCEPTED + TX_EXCESS, "unique_received": TX_ACCEPTED,
            "missing": TX_EXCESS, "rx_full_delta": 0, "tx_full_delta": TX_EXCESS},
        "drain_and_resume": true,
        "cancellation": true
    })
}

#[tokio::test]
async fn net01_counts_actual_queue_overflows() {
    let report = tokio::time::timeout(DEADLINE, run_fixture())
        .await
        .expect("NET-01 exceeded 10 seconds; a production queue or stop did not progress");
    println!("NET01_NETSTACK={report}");
    if let Some(path) = std::env::var_os("YOKAZE_NET01_QUEUE_JSON") {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .unwrap();
        serde_json::to_writer_pretty(&mut file, &report).unwrap();
        writeln!(file).unwrap();
    }
}
