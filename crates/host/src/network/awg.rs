//! Single-peer raw IP mode. No local proxy or second network adapter.
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{Mac, consts::U16},
};
use boringtun::noise::{Tunn, TunnResult, amnezia::AmneziaConfig};
use bytes::Bytes;
use ipnet::IpNet;
use rand::Rng;
use tokio::{net::UdpSocket, sync::mpsc};
use vpn_subscription::awg::{Field, Standalone};
use vpn_vless::SocketProtector;

use super::journal::Configuration;

#[derive(Default)]
pub(super) struct Traffic {
    pub sent: AtomicU64,
    pub received: AtomicU64,
}

pub(super) struct Peer {
    socket: UdpSocket,
    endpoint: SocketAddr,
    tunnel: Tunn,
    prelude: Option<Prelude>,
    pub mtu: u16,
    allowed: Vec<IpNet>,
    local: Vec<IpAddr>,
    pub traffic: Arc<Traffic>,
}

struct Prelude {
    key: [u8; 32],
    offset: usize,
    signatures: Vec<Vec<Field>>,
    junk: [u16; 3],
}

impl Prelude {
    fn new(c: &mut Standalone) -> Option<Self> {
        if c.signatures.is_empty() {
            return None;
        }
        let mut hash = Blake2s256::new();
        Digest::update(&mut hash, b"mac1----");
        Digest::update(&mut hash, c.public);
        Some(Self {
            key: hash.finalize().into(),
            offset: c.padding[0] as usize,
            signatures: std::mem::take(&mut c.signatures),
            junk: c.junk,
        })
    }

    // The pinned Rust API returns untyped UDP bytes. Verify MAC1 in addition
    // to length to avoid a false hit on data with a wide H1 range or padding.
    fn initiation(&self, packet: &[u8]) -> bool {
        if packet.len() != 148 + self.offset {
            return false;
        }
        let msg = &packet[self.offset..];
        let mut mac = Blake2sMac::<U16>::new_from_slice(&self.key).expect("32-byte MAC key");
        mac.update(&msg[..116]);
        mac.verify_slice(&msg[116..132]).is_ok()
    }
    fn render(fields: &[Field]) -> Vec<u8> {
        let mut result = Vec::new();
        let mut rng = rand::rng();
        for f in fields {
            match f {
                Field::Timestamp => {
                    let t = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    result.extend(t.to_be_bytes());
                }
                Field::Literal(bytes) => result.extend_from_slice(bytes),
                Field::Bytes(n) => result.extend((0..*n).map(|_| rng.random::<u8>())),
                Field::Digits(n) => result.extend((0..*n).map(|_| rng.random_range(b'0'..=b'9'))),
                Field::Letters(n) => result.extend((0..*n).map(|_| {
                    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"[rng.random_range(0..52)]
                })),
            }
        }
        result
    }

    async fn send(&self, socket: &UdpSocket) -> io::Result<()> {
        for fields in &self.signatures {
            socket.send(&Self::render(fields)).await?;
        }
        let [jc, min, max] = self.junk;
        for _ in 0..jc {
            let n = rand::random_range(min..=max);
            let mut datagram = vec![0; n as usize];
            rand::rng().fill(datagram.as_mut_slice());
            socket.send(&datagram).await?;
        }
        Ok(())
    }
}

fn tunnel(c: &Standalone) -> io::Result<Tunn> {
    let [(a, b), (d, e), (f, g), (h, i)] = c.headers;
    let [s1, s2, s3, s4] = c.padding;
    // I1-I5 precede Jc, including timed retries and rekeys.
    let [count, min, max] = if c.signatures.is_empty() {
        c.junk
    } else {
        [0; 3]
    };
    let settings = AmneziaConfig::new(s1, s2, s3, s4).with_pre_handshake_junk(count, min, max, 0);
    Tunn::new_with_amnezia(
        c.private.into(),
        c.public.into(),
        c.psk,
        c.keepalive,
        rand::random::<u32>() >> 8,
        None,
        a,
        b,
        d,
        e,
        f,
        g,
        h,
        i,
        settings,
    )
    .map_err(|_| io::Error::other("invalid AWG peer parameters"))
}

/// Generate a lease from the same parsed peer the service will consume.
/// Use host prefixes so a local assignment doesn't capture adjacent addresses.
pub fn awg_routes(bytes: &[u8], journal: &std::path::Path) -> io::Result<serde_json::Value> {
    let c = vpn_subscription::awg::from_bytes(bytes)?;
    tunnel(&c)?;
    let allowed = c
        .allowed
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .map_err(|_| io::Error::other("invalid allowed IP"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let allowed = IpNet::aggregate(&allowed);
    let v4 = c.addresses.iter().any(IpAddr::is_ipv4);
    let v6 = c.addresses.iter().any(IpAddr::is_ipv6);
    let full_v4 = allowed
        .iter()
        .any(|net| net.prefix_len() == 0 && net.addr().is_ipv4());
    let full_v6 = allowed
        .iter()
        .any(|net| net.prefix_len() == 0 && net.addr().is_ipv6());
    if !v4 || (full_v6 && v6 && !full_v4) || (full_v4 && v6 && !full_v6) {
        return Err(io::Error::other("unsupported AWG route families"));
    }
    let full_tun = full_v4 && full_v6 && v6;
    let full_ipv4 = full_v4 && !v6;
    let addresses = c
        .addresses
        .iter()
        .map(|ip| IpNet::from(*ip).to_string())
        .collect::<Vec<_>>();
    let routes = allowed
        .iter()
        .filter(|n| n.prefix_len() != 0 && (v6 || n.addr().is_ipv4()))
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let value = serde_json::json!({"journal":journal,"addresses":addresses,"routes":routes,"dns_ipv4":c.dns,"full_tun":full_tun,"full_ipv4":full_ipv4});
    let config: Configuration =
        serde_json::from_value(value.clone()).map_err(|_| io::Error::other("expected IPv4 DNS"))?;
    config.validate()?;
    validate(&c, &config)?;
    Ok(value)
}

fn validate(c: &Standalone, lease: &Configuration) -> io::Result<Vec<IpNet>> {
    let bad =
        || io::Error::other("AWG addresses, DNS or allowed IPs do not match the Wintun lease");
    let nets = |values: &[String]| {
        values
            .iter()
            .map(|n| n.parse::<IpNet>().map_err(|_| bad()))
            .collect::<io::Result<Vec<_>>>()
    };
    let allowed = IpNet::aggregate(&nets(&c.allowed)?);
    let addrs = nets(&lease.addresses)?;
    if addrs.is_empty()
        || addrs.iter().any(|net| !c.addresses.contains(&net.addr()))
        || (lease.full_ipv4
            && !allowed
                .iter()
                .any(|n| n.addr().is_ipv4() && n.prefix_len() == 0))
        || (lease.full_tun && allowed.iter().filter(|n| n.prefix_len() == 0).count() != 2)
        || nets(&lease.routes)?
            .iter()
            .any(|route| !allowed.iter().any(|n| n.contains(route)))
        || lease.dns_ipv4.iter().any(|ip| {
            !allowed.iter().any(|n| n.contains(&IpAddr::V4(*ip))) || !lease.captures((*ip).into())
        })
        || (!c.dns.is_empty()
            && c.dns
                != lease
                    .dns_ipv4
                    .iter()
                    .copied()
                    .map(IpAddr::V4)
                    .collect::<Vec<_>>())
        || (addrs.iter().any(|n| n.addr().is_ipv6()) && c.mtu < 1280)
    {
        return Err(bad());
    }
    Ok(allowed)
}

impl Peer {
    pub async fn connect(
        mut c: Standalone,
        lease: &Configuration,
        protector: &dyn SocketProtector,
    ) -> io::Result<Self> {
        let allowed = validate(&c, lease)?;
        let tunnel = tunnel(&c)?;
        let endpoint = tokio::net::lookup_host(&c.endpoint)
            .await?
            .next()
            .ok_or_else(|| io::Error::other("AWG endpoint unavailable"))?;
        let socket = std::net::UdpSocket::bind((
            if endpoint.is_ipv4() { "0.0.0.0" } else { "::" },
            c.listen_port,
        ))?;
        xray_transport::protect_std_udp_socket(&socket, Some(protector))
            .map_err(|_| io::Error::other("AWG physical binding failed"))?;
        socket.set_nonblocking(true)?;
        socket.connect(endpoint)?;
        let mut peer = Self {
            socket: UdpSocket::from_std(socket)?,
            endpoint,
            tunnel,
            prelude: Prelude::new(&mut c),
            mtu: c.mtu,
            allowed,
            local: c.addresses,
            traffic: Arc::default(),
        };
        // Authenticate before publishing a route or reporting connected.
        peer.drive(None).await?;
        Ok(peer)
    }

    pub async fn run(mut self, rx: mpsc::Receiver<Bytes>, tx: mpsc::Sender<Bytes>) {
        let _ = self.drive(Some((rx, tx))).await;
    }

    async fn drive(
        &mut self,
        mut channels: Option<(mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>)>,
    ) -> io::Result<()> {
        let mut timer = tokio::time::interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut wire = vec![0; 65536];
        let mut out = vec![0; 65536];
        let mut initiate = channels.is_none();
        loop {
            let mut action = if initiate {
                initiate = false;
                self.tunnel.format_handshake_initiation(&mut out, false)
            } else {
                tokio::select! {
                    _=timer.tick()=>self.tunnel.update_timers(&mut out),
                    size=self.socket.recv(&mut wire)=>self.tunnel.decapsulate_from(Some(self.endpoint),&wire[..size?],&mut out),
                    packet=async { match channels.as_mut(){Some((rx,_))=>rx.recv().await,None=>std::future::pending().await} }=>{
                        let Some(packet)=packet else{return Ok(())};
                        if !Tunn::dst_address(&packet).is_some_and(|dst|self.allowed.iter().any(|n|n.contains(&dst))) {continue;}
                        self.traffic.sent.fetch_add(packet.len() as u64,Ordering::Relaxed);
                        self.tunnel.encapsulate(&packet,&mut out)
                    }
                }
            };
            loop {
                match action {
                    TunnResult::WriteToNetwork(bytes) => {
                        if let Some(prelude) = &self.prelude
                            && prelude.initiation(bytes)
                        {
                            prelude.send(&self.socket).await?;
                        }
                        self.socket.send(bytes).await?;
                        action = self.tunnel.decapsulate(None, &[], &mut out);
                    }
                    TunnResult::WriteToTunnelV4(packet, _)
                    | TunnResult::WriteToTunnelV6(packet, _) => {
                        let source = match packet.first().map(|b| b >> 4) {
                            Some(4) if packet.len() >= 20 => {
                                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap())
                            }
                            Some(6) if packet.len() >= 40 => {
                                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap())
                            }
                            _ => break,
                        };
                        if self.allowed.iter().any(|n| n.contains(&source))
                            && Tunn::dst_address(packet)
                                .is_some_and(|dst| self.local.contains(&dst))
                            && let Some((_, tx)) = &channels
                        {
                            if tx.send(Bytes::copy_from_slice(packet)).await.is_err() {
                                return Ok(());
                            }
                            self.traffic
                                .received
                                .fetch_add(packet.len() as u64, Ordering::Relaxed);
                        }
                        break;
                    }
                    TunnResult::Err(_) if self.tunnel.is_expired() => {
                        return Err(io::Error::other("AWG peer expired"));
                    }
                    TunnResult::Done | TunnResult::Err(_) => break,
                }
            }
            if channels.is_none() && self.tunnel.stats().0.is_some() {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::{PublicKey, StaticSecret};
    use tokio::time::timeout;

    fn config(key: u8, peer: u8, ip: &str) -> Standalone {
        Standalone {
            private: [key; 32],
            public: PublicKey::from(&StaticSecret::from([peer; 32])).to_bytes(),
            psk: Some([7; 32]),
            endpoint: "127.0.0.1:51820".into(),
            addresses: vec![ip.parse().unwrap()],
            allowed: vec!["198.18.0.0/16".into()],
            keepalive: None,
            listen_port: 0,
            mtu: 1400,
            headers: [(100, 110), (200, 210), (300, 310), (400, 410)],
            padding: [11, 13, 7, 9],
            junk: [2, 32, 64],
            dns: vec![],
            signatures: vec![],
        }
    }

    async fn pair(mut c: Standalone, socket: UdpSocket, endpoint: SocketAddr) -> Peer {
        socket.connect(endpoint).await.unwrap();
        Peer {
            socket,
            endpoint,
            tunnel: tunnel(&c).unwrap(),
            prelude: Prelude::new(&mut c),
            mtu: c.mtu,
            allowed: vec!["198.18.0.0/16".parse().unwrap()],
            local: c.addresses,
            traffic: Arc::default(),
        }
    }

    #[test]
    fn generator_distinguishes_dual_stack_ipv4_and_scoped_routes() {
        let folder = tempfile::tempdir().unwrap();
        let lease = folder.path().join("lease.json");
        let fixture = |ip: &str, allowed: &str, dns: &str| {
            let profile = format!(
                "[Interface]\nAddress={ip}\nPrivateKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nDNS={dns}\nMTU=1400\n[Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint=fixture.test:51820\nAllowedIPs={allowed}"
            );
            awg_routes(profile.as_bytes(), &lease)
        };
        let v4 = fixture("192.0.2.1/24", "0.0.0.0/0", "192.0.2.10").unwrap();
        assert_eq!(v4["full_ipv4"], true);
        assert_eq!(v4["full_tun"], false);
        assert_eq!(v4["addresses"][0], "192.0.2.1/32");
        let both = fixture("192.0.2.1,fd00::1", "0.0.0.0/0,::/0", "192.0.2.10").unwrap();
        assert_eq!(both["full_tun"], true);
        assert_eq!(both["full_ipv4"], false);
        let scoped = fixture("192.0.2.1", "198.18.0.0/24", "198.18.0.101").unwrap();
        assert_eq!(scoped["routes"][0], "198.18.0.0/24");
        assert!(fixture("192.0.2.1", "198.18.0.0/24", "192.0.2.10").is_err());
        assert!(fixture("192.0.2.1", "0.0.0.0/0", "").is_err());
        assert!(!lease.exists());
    }

    #[tokio::test]
    async fn ordered_signatures_precede_junk_and_real_initiation() {
        let mut a = config(1, 2, "198.18.0.2");
        a.signatures = vec![
            vec![Field::Literal(vec![1, 2])],
            vec![Field::Digits(5), Field::Letters(6), Field::Timestamp],
        ];
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut peer = pair(
            a,
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            sink.local_addr().unwrap(),
        )
        .await;
        let mut buf = [0; 512];
        let test = async {
            for i in 0..5 {
                let n = sink.recv(&mut buf).await.unwrap();
                match i {
                    0 => assert_eq!(&buf[..n], &[1, 2]),
                    1 => {
                        assert_eq!(n, 15);
                        assert!(buf[..5].iter().all(u8::is_ascii_digit));
                        assert!(buf[5..11].iter().all(u8::is_ascii_alphabetic));
                    }
                    2 | 3 => assert!((32..=64).contains(&n)),
                    _ => assert_eq!(n, 148 + 11),
                }
            }
        };
        tokio::select! {
            _=peer.drive(None)=>panic!("unexpected handshake completion"),
            result=timeout(Duration::from_secs(2),test)=>result.unwrap(),
        }
    }

    #[tokio::test]
    async fn authenticated_loopback_transfers_ip_and_rejects_mismatched_routes() {
        let mut a = config(1, 2, "198.18.0.2");
        let b = config(2, 1, "198.18.0.3");
        let lease = Configuration {
            journal: "unused".into(),
            addresses: vec!["198.18.0.2/32".into()],
            routes: vec!["203.0.113.0/24".into()],
            full_tun: false,
            full_ipv4: false,
            dns_ipv4: vec![],
        };
        assert!(validate(&a, &lease).is_err());
        a.allowed.push("203.0.113.0/24".into());
        validate(&a, &lease).unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = first.local_addr().unwrap();
        let mut a = pair(a, first, second.local_addr().unwrap()).await;
        let b = pair(b, second, addr).await;
        let (_hold, rx) = mpsc::channel(1);
        let (tx, mut received) = mpsc::channel(1);
        let responder = tokio::spawn(b.run(rx, tx));
        timeout(Duration::from_secs(3), a.drive(None))
            .await
            .unwrap()
            .unwrap();
        let (send, rx) = mpsc::channel(1);
        let (tx, _hold) = mpsc::channel(1);
        let initiator = tokio::spawn(a.run(rx, tx));
        let packet =
            super::super::tests::udp_packet([198, 18, 0, 3], 31234, 4567, b"authenticated payload");
        send.send(packet.clone()).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap(),
            packet
        );
        initiator.abort();
        responder.abort();
    }
}
