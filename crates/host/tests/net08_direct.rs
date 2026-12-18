use std::time::Duration;
use xray_core_rs::xray_wireguard::Netstack;

#[tokio::test]
async fn direct_udp_matches_wire_format_and_rejects_oversize() {
    for (local, remote, header) in [
        ("198.18.0.2", "198.18.0.3:19324", 20),
        ("2001:db8::2", "[2001:db8::3]:19324", 40),
    ] {
        let (stack, mut packets) = Netstack::start(vec![local.parse().unwrap()], 1400).unwrap();
        let session = stack
            .open_udp_direct_tx(remote.parse().unwrap())
            .await
            .unwrap();
        assert!(
            session
                .send(&vec![1; session.max_payload() + 1])
                .await
                .is_err()
        );
        for len in [0, 1, 123, session.max_payload()] {
            let data = vec![42; len];
            session.send(&data).await.unwrap();
            let packet = tokio::time::timeout(Duration::from_secs(2), packets.outgoing.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&packet[header + 8..], &data);
            let udp = &packet[header..];
            assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), 19324);
            let mut sum = 17 + udp.len() as u32;
            for part in [
                if header == 20 {
                    &packet[12..20]
                } else {
                    &packet[8..40]
                },
                udp,
            ] {
                for pair in part.chunks(2) {
                    sum += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32;
                }
            }
            while sum > 65535 {
                sum = (sum & 65535) + (sum >> 16);
            }
            assert_eq!(sum, 65535);
        }
        assert!(packets.outgoing.try_recv().is_err());
        stack.close();
        assert!(session.send(b"stopped").await.is_err());
    }
}
