use super::*;
use std::future::Future;
use std::task::{Context, Poll, Waker};

enum ReadStep {
    Data(Bytes),
    Pending,
    End(RemoteReadEnd),
}

struct FramedReader(VecDeque<ReadStep>);

impl AsyncRead for FramedReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self
            .0
            .pop_front()
            .expect("unexpected read after terminal result")
        {
            ReadStep::Pending => Poll::Pending,
            ReadStep::End(RemoteReadEnd::Closed) => Poll::Ready(Ok(())),
            ReadStep::End(RemoteReadEnd::Failed(_)) => {
                Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
            }
            ReadStep::Data(data) => {
                let n = buffer.remaining().min(data.len());
                buffer.put_slice(&data[..n]);
                if n < data.len() {
                    self.0.push_front(ReadStep::Data(data.slice(n..)));
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[tokio::test]
async fn ready_frames_are_batched_without_waiting_for_more_data() {
    let mut reader = FramedReader(VecDeque::from([
        ReadStep::Data(Bytes::from_static(b"first")),
        ReadStep::Data(Bytes::from_static(b"second")),
        ReadStep::Pending,
        ReadStep::Data(Bytes::from_static(b"tail")),
        ReadStep::End(RemoteReadEnd::Closed),
    ]));
    // The reader deliberately cannot wake this task. Waiting for another
    // frame after Pending would leave this future pending instead of returning.
    let mut batch = Box::pin(read_remote_batch(&mut reader, 32));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        batch.as_mut().poll(&mut cx),
        Poll::Ready((Bytes::from_static(b"firstsecond"), None))
    );
    drop(batch);
    assert_eq!(
        read_remote_batch(&mut reader, 32).await,
        (Bytes::from_static(b"tail"), Some(RemoteReadEnd::Closed))
    );
}

#[tokio::test]
async fn batching_keeps_tail_bytes_before_eof_or_error_and_respects_capacity() {
    for end in [RemoteReadEnd::Closed, RemoteReadEnd::Failed("conn_reset")] {
        let mut reader = FramedReader(VecDeque::from([
            ReadStep::Data(Bytes::from_static(b"12345")),
            ReadStep::Data(Bytes::from_static(b"67890")),
            ReadStep::End(end),
        ]));
        assert_eq!(
            read_remote_batch(&mut reader, 8).await,
            (Bytes::from_static(b"12345678"), None)
        );
        assert_eq!(
            read_remote_batch(&mut reader, 8).await,
            (Bytes::from_static(b"90"), Some(end))
        );
        assert!(reader.0.is_empty());
    }
}

#[tokio::test]
async fn a_pending_download_read_holds_no_buffer_and_coalesces_up_to_a_chunk() {
    // Nothing ready: the read waits without a buffer of its own.
    let mut reader = FramedReader(VecDeque::from([ReadStep::Pending]));
    let mut batch = Box::pin(read_remote_batch(&mut reader, TCP_DOWNLOAD_CHUNK_SIZE));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(batch.as_mut().poll(&mut cx).is_pending());
    drop(batch);

    // Ready frames are coalesced up to the chunk size, whatever their sizes,
    // and handed on at the size they came to.
    let frames: Vec<Bytes> = (0..5u8)
        .map(|i| Bytes::from(vec![i; 20 * 1024 + usize::from(i)]))
        .collect();
    let expected: Vec<u8> = frames.iter().flat_map(|frame| frame.to_vec()).collect();
    let mut steps: VecDeque<_> = frames.into_iter().map(ReadStep::Data).collect();
    steps.push_back(ReadStep::Pending);
    let mut reader = FramedReader(steps);
    let (first, end) = read_remote_batch(&mut reader, TCP_DOWNLOAD_CHUNK_SIZE).await;
    assert_eq!(end, None);
    assert_eq!(first.as_ref(), &expected[..TCP_DOWNLOAD_CHUNK_SIZE]);
    let (rest, end) = read_remote_batch(&mut reader, TCP_DOWNLOAD_CHUNK_SIZE).await;
    assert_eq!(end, None);
    assert_eq!(rest.as_ref(), &expected[TCP_DOWNLOAD_CHUNK_SIZE..]);

    for len in [16 * 1024, TCP_DOWNLOAD_CHUNK_SIZE / 2 + 1] {
        let mut reader = FramedReader(VecDeque::from([
            ReadStep::Data(Bytes::from(vec![0x5a; len])),
            ReadStep::End(RemoteReadEnd::Closed),
        ]));
        let (data, end) = read_remote_batch(&mut reader, TCP_DOWNLOAD_CHUNK_SIZE).await;
        assert_eq!((data.len(), end), (len, Some(RemoteReadEnd::Closed)));
        assert!(data.iter().all(|byte| *byte == 0x5a));
    }
}

fn add_flow(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
) -> SocketHandle {
    let handle = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
    ));
    let (to_remote, _) = mpsc::channel(1);
    flows.insert(
        handle,
        TcpFlow {
            generation: 1,
            to_remote: Some(to_remote),
            task: None,
            remote_open: false,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: false,
            send_buffer_idle_since: None,
            recv_buffer_idle_since: None,
            tx_bytes: 0,
            rx_bytes: 0,
            hot_send_extra: 0,
            hot_recv_extra: 0,
            recv_window_limit: 0,
        },
    );
    handle
}

fn data_event(handle: SocketHandle, data: &'static [u8]) -> StackEvent {
    StackEvent::RemoteData {
        handle,
        generation: 1,
        data: Bytes::from_static(data),
        delivery: DownloadDelivery::test(),
    }
}

#[test]
fn stalled_reader_does_not_block_tcp_udp_or_close_events() {
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let slow = add_flow(&mut sockets, &mut flows);
    let fast = add_flow(&mut sockets, &mut flows);
    let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
    let limit = budget.per_flow_limit();
    let flow = flows.get_mut(&slow).unwrap();
    flow.pending_remote.push_back(Bytes::from(vec![0; limit]));
    flow.pending_remote_bytes = limit;
    budget.record_pending_remote_enqueue(0, limit);
    let mut delayed = VecDeque::new();
    let mut udp = HashMap::new();
    let mut device = PacketDevice::new(1500);
    let (tx, mut rx) = mpsc::channel(8);
    for event in [
        data_event(slow, b"slow"),
        StackEvent::RemoteOpened {
            handle: fast,
            generation: 1,
            upload_queue_packets: None,
        },
        data_event(fast, b"fast"),
        StackEvent::UdpDatagram {
            client: IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 12000),
            source: IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 53),
            payload: Bytes::from_static(b"udp"),
        },
        StackEvent::RemoteClosed {
            handle: fast,
            generation: 1,
        },
    ] {
        tx.try_send(event).unwrap();
    }
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    let fast_flow = &flows[&fast];
    assert!(
        fast_flow.remote_open,
        "a full reader must not block another flow's open event"
    );
    assert_eq!(fast_flow.pending_remote.front().unwrap().as_ref(), b"fast");
    assert!(fast_flow.remote_closed);
    assert!(
        device.has_pending_outbound(),
        "UDP delivery must bypass a stalled TCP reader"
    );
    assert_eq!(delayed.len(), 1);
    assert_eq!(budget.pending_total_bytes(), limit + 4);
    tx.try_send(StackEvent::RemoteAborted {
        handle: slow,
        generation: 1,
    })
    .unwrap();
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    assert!(
        flows[&slow].remote_aborted,
        "host cancellation must bypass data backpressure"
    );
}

#[tokio::test]
async fn cancelled_delivery_keeps_one_deferred_chunk_per_flow() {
    let (tx, mut rx) = mpsc::channel(8);
    let serial = Arc::new(tokio::sync::Mutex::new(()));
    let mut cx = Context::from_waker(Waker::noop());
    let handle = SocketHandle::default();
    let mut first = Box::pin(send_remote_data(
        &tx,
        &serial,
        handle,
        1,
        Bytes::from(vec![1; 100_000]),
    ));
    assert!(first.as_mut().poll(&mut cx).is_pending());
    let held = rx.try_recv().unwrap();
    assert!(rx.try_recv().is_err());
    let StackEvent::RemoteData { ref data, .. } = held else {
        panic!("data event")
    };
    assert_eq!(data.len(), TCP_DOWNLOAD_CHUNK_SIZE);
    drop(first);
    assert!(
        serial.clone().try_lock_owned().is_err(),
        "cancelling the sender must retain the gate until the queued event is handled"
    );
    let mut second = Box::pin(send_remote_data(
        &tx,
        &serial,
        handle,
        1,
        Bytes::from_static(b"second"),
    ));
    assert!(second.as_mut().poll(&mut cx).is_pending());
    assert!(rx.try_recv().is_err());
    drop(held); // Same release path as a stale-generation or aborted event.
    assert!(second.as_mut().poll(&mut cx).is_pending());
    let StackEvent::RemoteData { data, delivery, .. } = rx.try_recv().unwrap() else {
        panic!("data event")
    };
    assert_eq!(data.as_ref(), b"second");
    delivery.complete();
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

#[tokio::test]
async fn concurrent_dns_frames_keep_order_and_bound_each_chunk() {
    let (tx, mut rx) = mpsc::channel(8);
    let serial = Arc::new(tokio::sync::Mutex::new(()));
    let mut cx = Context::from_waker(Waker::noop());
    let handle = SocketHandle::default();
    let expected = vec![0xa5; 2 * TCP_DOWNLOAD_CHUNK_SIZE + 7];
    let mut first = Box::pin(send_remote_data(
        &tx,
        &serial,
        handle,
        1,
        Bytes::from(expected.clone()),
    ));
    let mut second = Box::pin(send_remote_data(
        &tx,
        &serial,
        handle,
        1,
        Bytes::from_static(b"next frame"),
    ));
    let mut received = Vec::new();
    for length in [TCP_DOWNLOAD_CHUNK_SIZE, TCP_DOWNLOAD_CHUNK_SIZE, 7] {
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        let event = rx.try_recv().unwrap();
        assert!(
            rx.try_recv().is_err(),
            "only one unacknowledged chunk per TCP flow"
        );
        let StackEvent::RemoteData { data, delivery, .. } = event else {
            panic!("data event")
        };
        assert_eq!(data.len(), length);
        received.extend_from_slice(&data);
        delivery.complete();
    }
    assert_eq!(received, expected);
    assert!(matches!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(second.as_mut().poll(&mut cx).is_pending());
    let StackEvent::RemoteData { data, delivery, .. } = rx.try_recv().unwrap() else {
        panic!("data event")
    };
    assert_eq!(data.as_ref(), b"next frame");
    delivery.complete();
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn global_upload_pressure_defers_data_but_not_control_and_recovers() {
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let handle = add_flow(&mut sockets, &mut flows);
    let mut budget = FlowBudgetState::new(LOW_MEMORY_FLOW_BUDGET_POLICY);
    let upload = budget
        .reserve_pending_upload(budget.hard_total_bytes(), None)
        .unwrap();
    let mut delayed = VecDeque::new();
    let mut udp = HashMap::new();
    let mut device = PacketDevice::new(1500);
    let (tx, mut rx) = mpsc::channel(8);
    tx.try_send(data_event(handle, b"tail")).unwrap();
    tx.try_send(StackEvent::RemoteClosed {
        handle,
        generation: 1,
    })
    .unwrap();
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    assert!(flows[&handle].remote_closed);
    assert!(
        flows[&handle].has_deferred_remote_data,
        "EOF must wait for deferred data"
    );
    assert!(flows[&handle].pending_remote.is_empty());
    assert_eq!(budget.pending_tcp_buffer_bytes(), budget.hard_total_bytes());
    drop(upload);
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    assert!(delayed.is_empty());
    assert!(!flows[&handle].has_deferred_remote_data);
    assert_eq!(
        flows[&handle].pending_remote.front().unwrap().as_ref(),
        b"tail"
    );
    assert_eq!(budget.pending_tcp_buffer_bytes(), 4);
    assert!(!budget.pressure_active());
}

#[tokio::test]
async fn remote_prefetch_stops_at_256_kib_and_resumes_after_stack_progress() {
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let handle = add_flow(&mut sockets, &mut flows);
    let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
    let serial = Arc::new(tokio::sync::Mutex::new(()));
    let (tx, mut rx) = mpsc::channel(8);
    let mut delayed = VecDeque::new();
    let mut udp = HashMap::new();
    let mut device = PacketDevice::new(1500);
    let mut sender = Box::pin(send_remote_data(
        &tx,
        &serial,
        handle,
        1,
        Bytes::from(vec![0xa5; 5 * TCP_DOWNLOAD_CHUNK_SIZE]),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4 {
        assert!(sender.as_mut().poll(&mut cx).is_pending());
        drain_stack_events(
            &mut rx,
            &mut delayed,
            &mut flows,
            &mut budget,
            &mut udp,
            &mut device,
            None,
        );
    }
    assert_eq!(flows[&handle].pending_remote_bytes, 256 * 1024);
    assert!(sender.as_mut().poll(&mut cx).is_pending());
    assert!(
        rx.try_recv().is_err(),
        "a fifth chunk must stay at the producer"
    );

    // Model one complete chunk copied into smoltcp's send buffer.
    let flow = flows.get_mut(&handle).unwrap();
    let consumed = flow.pending_remote.pop_front().unwrap();
    budget.record_pending_remote_dequeue(flow.pending_remote_bytes, consumed.len());
    flow.pending_remote_bytes -= consumed.len();
    acknowledge_remote_data(flow);
    assert!(sender.as_mut().poll(&mut cx).is_pending());
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    assert_eq!(flows[&handle].pending_remote_bytes, 256 * 1024);
    assert_eq!(budget.pending_total_bytes(), 256 * 1024);
    assert!(delayed.is_empty());
}

#[test]
fn stale_deferred_data_does_not_change_reused_flow() {
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let handle = add_flow(&mut sockets, &mut flows);
    flows.get_mut(&handle).unwrap().generation = 2;
    let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
    let mut delayed = VecDeque::from([data_event(handle, b"old")]);
    let (_tx, mut rx) = mpsc::channel(1);
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut HashMap::new(),
        &mut PacketDevice::new(1500),
        None,
    );
    assert!(delayed.is_empty());
    assert!(flows[&handle].pending_remote.is_empty());
    assert!(!flows[&handle].has_deferred_remote_data);
    assert_eq!(budget.pending_total_bytes(), 0);
}

#[test]
fn fin_waits_for_deferred_tail_before_closing_the_local_tcp_socket() {
    use super::tests::{build_ipv4_tcp_packet, ipv4_tcp_sequence};
    let client_ip = Ipv4Addr::new(10, 10, 0, 2);
    let server_ip = Ipv4Addr::new(203, 0, 113, 7);
    let mut device = PacketDevice::new(1500);
    let mut iface = Interface::new(
        InterfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        Instant::now(),
    );
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let handle = add_flow(&mut sockets, &mut flows);
    sockets.get_mut::<tcp::Socket>(handle).listen(443).unwrap();
    device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
        client_ip,
        49152,
        server_ip,
        443,
        1000,
        0,
        0x02,
        &[],
    )));
    iface.poll(Instant::now(), &mut device, &mut sockets);
    let server_seq = ipv4_tcp_sequence(&device.pop_outbound().unwrap()).unwrap();
    device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
        client_ip,
        49152,
        server_ip,
        443,
        1001,
        server_seq + 1,
        0x10,
        &[],
    )));
    iface.poll(Instant::now(), &mut device, &mut sockets);
    assert_eq!(
        sockets.get::<tcp::Socket>(handle).state(),
        tcp::State::Established
    );

    let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
    let upload = budget
        .reserve_pending_upload(budget.hard_total_bytes(), None)
        .unwrap();
    let mut delayed = VecDeque::new();
    let mut udp = HashMap::new();
    let (tx, mut rx) = mpsc::channel(2);
    tx.try_send(data_event(handle, b"last bytes")).unwrap();
    tx.try_send(StackEvent::RemoteClosed {
        handle,
        generation: 1,
    })
    .unwrap();
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    assert_eq!(
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget),
        0
    );
    assert_eq!(
        sockets.get::<tcp::Socket>(handle).state(),
        tcp::State::Established,
        "a close notification must not overtake data held by global backpressure"
    );
    drop(upload);
    drain_stack_events(
        &mut rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    assert_eq!(
        write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget),
        b"last bytes".len()
    );
    let socket = sockets.get::<tcp::Socket>(handle);
    assert_eq!(socket.send_queue(), b"last bytes".len());
    assert_eq!(socket.state(), tcp::State::FinWait1);
    assert!(flows[&handle].pending_remote_delivery.is_none());
    assert_eq!(budget.pending_total_bytes(), 0);
}

fn test_udp_flow(
    budget: &FlowBudgetState,
) -> (UdpFlowKey, UdpFlow, mpsc::Receiver<QueuedDatagram>) {
    let key = UdpFlowKey::new(
        IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 12000),
        IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 443),
    );
    let (to_remote, from_stack) = mpsc::channel(UDP_BRIDGE_CHANNEL_DEPTH);
    let flow = UdpFlow {
        to_remote,
        queued: budget.udp_queued_bytes_for_new_flow(),
        generation: 7,
        last_used_sequence: 0,
        task: None,
        permit: None,
    };
    (key, flow, from_stack)
}

#[test]
fn full_udp_queue_drops_the_datagram_but_keeps_the_flow() {
    let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
    let (key, flow, mut from_stack) = test_udp_flow(&budget);
    let mut flows = HashMap::from([(key, flow)]);
    for _ in 0..UDP_BRIDGE_CHANNEL_DEPTH {
        forward_udp_payload(&mut flows, key, Bytes::from_static(b"burst"), &mut budget);
    }
    assert_eq!(budget.udp_channel_dropped_packets(), 0);

    forward_udp_payload(&mut flows, key, Bytes::from_static(b"over"), &mut budget);
    assert_eq!(budget.udp_channel_dropped_packets(), 1);
    assert_eq!(flows[&key].generation, 7, "a full queue must keep the flow");

    from_stack.try_recv().unwrap();
    assert!(
        matches!(
            budget.admit_udp_flow(&mut flows, key),
            UdpFlowAdmission::Existing
        ),
        "the next datagram must reuse the flow instead of opening a new one"
    );
    forward_udp_payload(&mut flows, key, Bytes::from_static(b"later"), &mut budget);
    let queued: Vec<_> = std::iter::from_fn(|| from_stack.try_recv().ok())
        .map(QueuedDatagram::into_payload)
        .collect();
    assert_eq!(queued.len(), UDP_BRIDGE_CHANNEL_DEPTH);
    assert_eq!(queued.last().unwrap().as_ref(), b"later");
    assert_eq!(budget.udp_channel_dropped_packets(), 1);
    assert_eq!(budget.udp_queued_bytes.load(Ordering::Acquire), 0);

    drop(from_stack);
    forward_udp_payload(&mut flows, key, Bytes::from_static(b"closed"), &mut budget);
    assert!(
        flows.is_empty(),
        "a closed queue means the bridge ended, so the flow is forgotten"
    );
    assert_eq!(budget.udp_channel_dropped_packets(), 2);
    assert_eq!(budget.udp_queued_bytes.load(Ordering::Acquire), 0);
}

fn other_udp_flow(
    budget: &FlowBudgetState,
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    port: u16,
) -> (UdpFlowKey, mpsc::Receiver<QueuedDatagram>) {
    let key = UdpFlowKey::new(
        IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), port),
        IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 443),
    );
    let (_, mut flow, receiver) = test_udp_flow(budget);
    flow.generation = u64::from(port);
    flows.insert(key, flow);
    (key, receiver)
}

fn forward_udp_datagrams(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    key: UdpFlowKey,
    count: usize,
    len: usize,
    budget: &mut FlowBudgetState,
) {
    for _ in 0..count {
        forward_udp_payload(flows, key, Bytes::from(vec![7; len]), budget);
    }
}

#[test]
fn udp_queues_are_bounded_in_bytes_per_flow_and_in_total() {
    let policy = LOW_MEMORY_FLOW_BUDGET_POLICY;
    let per_flow = policy.udp.max_queued_bytes_per_flow;
    let total = policy.udp.max_queued_bytes_total;
    let mut budget = FlowBudgetState::new(policy);
    let (key, flow, mut from_stack) = test_udp_flow(&budget);
    let mut flows = HashMap::from([(key, flow)]);

    // A full channel of datagrams from a 1500-byte MTU fits in the bytes.
    let full_mtu = 1500 - 28;
    forward_udp_datagrams(
        &mut flows,
        key,
        UDP_BRIDGE_CHANNEL_DEPTH,
        full_mtu,
        &mut budget,
    );
    assert_eq!(budget.udp_channel_dropped_packets(), 0);
    while from_stack.try_recv().is_ok() {}
    assert_eq!(budget.udp_queued_bytes.load(Ordering::Acquire), 0);

    // Datagrams from a 9000-byte MTU fill the bytes first.
    let datagram = 9000 - 28;
    let fit = per_flow / datagram;
    assert!(fit < UDP_BRIDGE_CHANNEL_DEPTH);
    forward_udp_datagrams(&mut flows, key, fit + 1, datagram, &mut budget);
    assert_eq!(budget.udp_channel_dropped_packets(), 1);
    assert_eq!(flows[&key].queued.flow(), fit * datagram);
    assert_eq!(
        budget.udp_queued_bytes.load(Ordering::Acquire),
        fit * datagram
    );

    // Taking a datagram out of the queue makes room for another.
    let first = from_stack.try_recv().unwrap().into_payload();
    assert_eq!(first.len(), datagram);
    forward_udp_datagrams(&mut flows, key, 1, datagram, &mut budget);
    assert_eq!(budget.udp_channel_dropped_packets(), 1);

    // Other flows share the total.
    let mut others = Vec::new();
    let mut port = 20000;
    while budget.udp_queued_bytes.load(Ordering::Acquire) + per_flow <= total {
        let (other_key, receiver) = other_udp_flow(&budget, &mut flows, port);
        others.push(receiver);
        forward_udp_datagrams(&mut flows, other_key, fit, datagram, &mut budget);
        port += 1;
    }
    let drops = budget.udp_channel_dropped_packets();
    let room = total - budget.udp_queued_bytes.load(Ordering::Acquire);
    assert!(
        room >= datagram,
        "the last flow below takes some by the total"
    );
    let (last_key, last_receiver) = other_udp_flow(&budget, &mut flows, port);
    forward_udp_datagrams(&mut flows, last_key, fit, datagram, &mut budget);
    assert_eq!(flows[&last_key].queued.flow(), room / datagram * datagram);
    assert_eq!(
        budget.udp_channel_dropped_packets() - drops,
        (fit - room / datagram) as u64,
        "the total is shared by every flow"
    );
    assert!(budget.udp_queued_bytes.load(Ordering::Acquire) <= total);

    // Queues that end give back what they held.
    drop(others);
    drop(last_receiver);
    drop(from_stack);
    assert_eq!(budget.udp_queued_bytes.load(Ordering::Acquire), 0);
}

#[test]
fn a_udp_flow_keeps_a_floor_when_other_flows_fill_the_total() {
    let policy = MOBILE_FLOW_BUDGET_POLICY;
    let total = policy.udp.max_queued_bytes_total;
    let mut budget = FlowBudgetState::new(policy);
    let mut flows = HashMap::new();

    // Bulk flows to a slow outbound fill the total, with room left in
    // their channels.
    let mut bulk = Vec::new();
    let mut port = 20000;
    while budget.udp_queued_bytes.load(Ordering::Acquire) < total {
        let (key, receiver) = other_udp_flow(&budget, &mut flows, port);
        bulk.push((key, receiver));
        forward_udp_datagrams(&mut flows, key, 200, 1200, &mut budget);
        port += 1;
    }
    let (bulk_key, _) = bulk[0];
    let drops = budget.udp_channel_dropped_packets();
    forward_udp_datagrams(&mut flows, bulk_key, 1, 1200, &mut budget);
    assert_eq!(
        budget.udp_channel_dropped_packets(),
        drops + 1,
        "a flow past its floor waits for the total"
    );

    // Another flow still queues a few datagrams of its own.
    let (quiet, mut quiet_rx) = other_udp_flow(&budget, &mut flows, 30000);
    let floor = UDP_FLOW_QUEUE_FLOOR_BYTES / 1200;
    assert!(floor >= 4);
    forward_udp_datagrams(&mut flows, quiet, floor + 1, 1200, &mut budget);
    assert_eq!(flows[&quiet].queued.flow(), floor * 1200);
    assert_eq!(budget.udp_channel_dropped_packets(), drops + 2);
    assert!(
        budget.udp_queued_bytes.load(Ordering::Acquire)
            <= total + flows.len() * UDP_FLOW_QUEUE_FLOOR_BYTES
    );

    // An empty queue takes a datagram larger than the floor.
    let (jumbo, _jumbo_rx) = other_udp_flow(&budget, &mut flows, 30001);
    forward_udp_datagrams(&mut flows, jumbo, 1, 9000 - 28, &mut budget);
    assert_eq!(flows[&jumbo].queued.flow(), 9000 - 28);

    // Draining frees the floor for the next datagrams.
    while quiet_rx.try_recv().is_ok() {}
    forward_udp_datagrams(&mut flows, quiet, 1, 1200, &mut budget);
    assert_eq!(flows[&quiet].queued.flow(), 1200);
    assert_eq!(budget.udp_channel_dropped_packets(), drops + 2);
}

#[test]
fn queued_udp_datagrams_do_not_share_the_tun_read_buffer() {
    let mut budget = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
    let (key, flow, mut from_stack) = test_udp_flow(&budget);
    let mut flows = HashMap::from([(key, flow)]);
    let read_buffer = Bytes::from(vec![3; 64 * 1024]);
    let payload = read_buffer.slice(100..1300);
    forward_udp_payload(&mut flows, key, payload.clone(), &mut budget);
    let queued = from_stack.try_recv().unwrap().into_payload();
    assert_eq!(queued, payload);
    assert!(
        !std::ptr::eq(queued.as_ptr(), payload.as_ptr()),
        "a queued datagram must not keep the 64 KiB read buffer alive"
    );
}

#[test]
fn tun_tcp_socket_buffers_grow_only_when_the_flow_carries_data() {
    use super::tests::{build_ipv4_tcp_packet, ipv4_tcp_sequence};
    assert_eq!(tcp_initial_rx_buffer_size(1500), TCP_INITIAL_RX_BUFFER_SIZE);
    assert_eq!(tcp_initial_rx_buffer_size(9000), 2 * (9000 - 40));
    assert!(tcp_initial_rx_buffer_size(9000) < tcp_rx_buffer_size(9000));

    let tun = TunEndpoint::new(xray_tun::TunConfig {
        mtu: 1500,
        queue_depth: 16,
    });
    let client_ip = Ipv4Addr::new(10, 10, 0, 2);
    let server_ip = Ipv4Addr::new(192, 0, 2, 1);
    let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), 443);
    let mut device = PacketDevice::new(1500);
    let mut iface = Interface::new(
        InterfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        Instant::now(),
    );
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());
    let mut listeners = HashMap::new();
    add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
    let handle = listeners[&endpoint].handle;
    let capacities = |sockets: &SocketSet<'static>| {
        let socket = sockets.get::<tcp::Socket>(handle);
        (socket.recv_capacity(), socket.send_capacity())
    };
    assert_eq!(capacities(&sockets), (TCP_INITIAL_RX_BUFFER_SIZE, 0));

    device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
        client_ip,
        49152,
        server_ip,
        443,
        1000,
        0,
        0x02,
        &[],
    )));
    iface.poll(Instant::now(), &mut device, &mut sockets);
    let server_seq = ipv4_tcp_sequence(&device.pop_outbound().unwrap()).unwrap();
    device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
        client_ip,
        49152,
        server_ip,
        443,
        1001,
        server_seq + 1,
        0x10,
        &[],
    )));
    iface.poll(Instant::now(), &mut device, &mut sockets);
    assert_eq!(
        sockets.get::<tcp::Socket>(handle).state(),
        tcp::State::Established
    );

    let (to_remote, mut from_stack) = mpsc::channel(1);
    let mut flows = HashMap::from([(
        handle,
        TcpFlow {
            generation: 1,
            to_remote: Some(to_remote),
            task: None,
            remote_open: false,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: false,
            send_buffer_idle_since: None,
            recv_buffer_idle_since: None,
            tx_bytes: 0,
            rx_bytes: 0,
            hot_send_extra: 0,
            hot_recv_extra: 0,
            recv_window_limit: 0,
        },
    )]);
    let mut budget = FlowBudgetState::new(LOW_MEMORY_FLOW_BUDGET_POLICY);

    // A flow whose outbound is still opening keeps the small buffers.
    read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
    write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
    assert_eq!(capacities(&sockets), (TCP_INITIAL_RX_BUFFER_SIZE, 0));

    // So does an open one whose client has sent nothing.
    flows.get_mut(&handle).unwrap().remote_open = true;
    read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
    write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
    assert_eq!(capacities(&sockets), (TCP_INITIAL_RX_BUFFER_SIZE, 0));

    // The client's first data gives it the full receive buffer, and the
    // larger window goes out at once.
    while device.pop_outbound().is_some() {}
    device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
        client_ip,
        49152,
        server_ip,
        443,
        1001,
        server_seq + 1,
        0x18,
        b"hello",
    )));
    iface.poll(Instant::now(), &mut device, &mut sockets);
    read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
    assert_eq!(capacities(&sockets), (tcp_rx_buffer_size(1500), 0));
    assert_eq!(from_stack.try_recv().unwrap().data.as_ref(), b"hello");
    iface.poll(Instant::now(), &mut device, &mut sockets);
    let window = std::iter::from_fn(|| device.pop_outbound())
        .last()
        .map(|packet| u16::from_be_bytes([packet[34], packet[35]]))
        .expect("the stack acknowledges the data");
    assert!(
        usize::from(window) > TCP_INITIAL_RX_BUFFER_SIZE,
        "window {window}"
    );

    // The remote's first bytes give it the send buffer.
    let flow = flows.get_mut(&handle).unwrap();
    flow.pending_remote
        .push_back(Bytes::from_static(b"response"));
    flow.pending_remote_bytes = 8;
    budget.record_pending_remote_enqueue(0, 8);
    write_remote_data_to_sockets(&mut sockets, &mut flows, &mut budget);
    assert_eq!(
        capacities(&sockets),
        (tcp_rx_buffer_size(1500), TCP_BUFFER_SIZE)
    );
}

#[test]
fn split_stack_channels_isolate_control_udp_and_dns_from_full_bulk_channel() {
    for profile in [TunRuntimeProfile::Desktop, TunRuntimeProfile::Throughput] {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile));
        assert_eq!(
            policy.stack_control_channel_depth,
            DESKTOP_STACK_CONTROL_CHANNEL_DEPTH
        );
        assert_eq!(
            policy.stack_bulk_data_channel_depth,
            DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH
        );
    }
    for profile in [
        TunRuntimeProfile::Mobile,
        TunRuntimeProfile::MobilePlus,
        TunRuntimeProfile::LowMemory,
    ] {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile));
        assert_eq!(
            policy.stack_control_channel_depth,
            STACK_EVENT_CHANNEL_DEPTH
        );
        assert_eq!(
            policy.stack_bulk_data_channel_depth,
            STACK_EVENT_CHANNEL_DEPTH
        );
    }

    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let bulk_flow = add_flow(&mut sockets, &mut flows);
    let interactive_flow = add_flow(&mut sockets, &mut flows);
    let mut budget = FlowBudgetState::new(DESKTOP_FLOW_BUDGET_POLICY);
    let mut delayed = VecDeque::new();
    let mut udp = HashMap::new();
    let mut device = PacketDevice::new(1500);

    let (control_tx, mut control_rx) = mpsc::channel(DESKTOP_STACK_CONTROL_CHANNEL_DEPTH);
    let (bulk_tx, mut bulk_rx) = mpsc::channel(DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH);

    // Saturate the bulk download channel to 100% capacity.
    for _ in 0..DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH {
        bulk_tx
            .try_send(data_event(bulk_flow, b"bulk"))
            .expect("bulk channel accepts up to desktop capacity");
    }
    assert!(
        bulk_tx
            .try_send(data_event(bulk_flow, b"overflow"))
            .is_err(),
        "bulk channel must be full"
    );

    // Control, UDP gaming/voice, and DNS replies on `control_tx` must never block.
    control_tx
        .try_send(StackEvent::RemoteOpened {
            handle: interactive_flow,
            generation: 1,
            upload_queue_packets: None,
        })
        .expect("RemoteOpened must not block behind full bulk channel");
    control_tx
        .try_send(StackEvent::UdpDatagram {
            client: IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 51000),
            source: IpEndpoint::new(IpAddress::v4(1, 1, 1, 1), DNS_PORT),
            payload: Bytes::from_static(b"dns-reply"),
        })
        .expect("DNS reply must not block behind full bulk channel");
    control_tx
        .try_send(StackEvent::UdpDatagram {
            client: IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 51001),
            source: IpEndpoint::new(IpAddress::v4(198, 51, 100, 9), 3478),
            payload: Bytes::from_static(b"voice-pkt"),
        })
        .expect("UDP datagram must not block behind full bulk channel");
    control_tx
        .try_send(StackEvent::RemoteClosed {
            handle: interactive_flow,
            generation: 1,
        })
        .expect("RemoteClosed must not block behind full bulk channel");

    drain_split_stack_events(
        &mut control_rx,
        &mut bulk_rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );

    assert!(
        flows[&interactive_flow].remote_open,
        "TCP open must be processed on the first tick even with a full bulk channel"
    );
    assert!(flows[&interactive_flow].remote_closed);
    let mut outbound_udp = Vec::new();
    while let Some(pkt) = device.pop_outbound() {
        outbound_udp.push(pkt);
    }
    assert_eq!(
        outbound_udp.len(),
        2,
        "both DNS and UDP datagrams must be emitted immediately"
    );
    // Bulk channel also made bounded progress in the same tick.
    assert_eq!(
        flows[&bulk_flow].pending_remote.len(),
        STACK_BULK_DATA_DRAIN_PER_TICK
    );
}

#[test]
fn heavy_control_and_udp_burst_never_starves_bulk_remote_data_drain() {
    let mut sockets = SocketSet::new(Vec::new());
    let mut flows = HashMap::new();
    let bulk_flow = add_flow(&mut sockets, &mut flows);
    let mut budget = FlowBudgetState::new(DESKTOP_FLOW_BUDGET_POLICY);
    let mut delayed = VecDeque::new();
    let mut udp = HashMap::new();
    let mut device = PacketDevice::new(1500);

    let (control_tx, mut control_rx) = mpsc::channel(DESKTOP_STACK_CONTROL_CHANNEL_DEPTH);
    let (bulk_tx, mut bulk_rx) = mpsc::channel(DESKTOP_STACK_BULK_DATA_CHANNEL_DEPTH);

    let control_total = STACK_CONTROL_DRAIN_PER_TICK + 20;
    for seq in 0..control_total {
        control_tx
            .try_send(StackEvent::UdpDatagram {
                client: IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 40000 + seq as u16),
                source: IpEndpoint::new(IpAddress::v4(203, 0, 113, 2), 3478),
                payload: Bytes::from_static(b"udp"),
            })
            .unwrap();
    }
    let bulk_total = STACK_BULK_DATA_DRAIN_PER_TICK + 16;
    for _ in 0..bulk_total {
        bulk_tx.try_send(data_event(bulk_flow, b"data")).unwrap();
    }

    drain_split_stack_events(
        &mut control_rx,
        &mut bulk_rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );

    let mut emitted_udp = 0usize;
    while device.pop_outbound().is_some() {
        emitted_udp += 1;
    }
    assert_eq!(
        emitted_udp, STACK_CONTROL_DRAIN_PER_TICK,
        "control/UDP drain is bounded per tick"
    );
    assert_eq!(
        flows[&bulk_flow].pending_remote.len(),
        STACK_BULK_DATA_DRAIN_PER_TICK,
        "bulk RemoteData must still drain its per-tick budget under heavy UDP load"
    );

    // Second tick drains the remainder of both channels.
    drain_split_stack_events(
        &mut control_rx,
        &mut bulk_rx,
        &mut delayed,
        &mut flows,
        &mut budget,
        &mut udp,
        &mut device,
        None,
    );
    let mut second_udp = 0usize;
    while device.pop_outbound().is_some() {
        second_udp += 1;
    }
    assert_eq!(second_udp, 20);
    assert_eq!(flows[&bulk_flow].pending_remote.len(), bulk_total);
}

fn build_ipv6_tcp_packet(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Bytes {
    let tcp_len = 20 + payload.len();
    let mut pkt = vec![0u8; 40 + tcp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[6] = TCP_PROTOCOL;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    let tcp = &mut pkt[40..];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[20..].copy_from_slice(payload);
    Bytes::from(pkt)
}

#[test]
fn inbound_batch_prioritizes_udp_dns_and_interactive_tcp_without_reordering_any_tcp_flow() {
    use super::tests::{build_ipv4_tcp_packet, ipv4_tcp_sequence};

    let client4 = Ipv4Addr::new(198, 18, 0, 2);
    let bulk_dst4 = Ipv4Addr::new(198, 51, 100, 10);
    let interactive_dst4 = Ipv4Addr::new(198, 51, 100, 20);
    let dns_dst4 = Ipv4Addr::new(1, 1, 1, 1);

    let bulk_a1 = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50001,
        bulk_dst4,
        443,
        1000,
        1,
        0x10,
        &[0xaa; 1400],
    ));
    let bulk_a2 = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50001,
        bulk_dst4,
        443,
        2400,
        1,
        0x10,
        &[0xbb; 1400],
    ));
    let udp_voice =
        build_ipv4_udp_packet(client4, 51000, interactive_dst4, 3478, b"voice").unwrap();
    let udp_dns = build_ipv4_udp_packet(client4, 51001, dns_dst4, DNS_PORT, b"dnsq").unwrap();
    let interactive_b1 = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50002,
        interactive_dst4,
        22,
        500,
        0,
        0x02,
        &[],
    ));
    let interactive_b2 = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50002,
        interactive_dst4,
        22,
        501,
        1,
        0x18,
        &[0x11; 64],
    ));
    // Small trailing ACK and FIN belonging to bulk TCP Flow A: MUST NOT jump
    // ahead of Flow A's earlier bulk segments!
    let bulk_a3_ack = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50001,
        bulk_dst4,
        443,
        3800,
        1,
        0x10,
        &[],
    ));
    let bulk_a4_fin = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50001,
        bulk_dst4,
        443,
        3800,
        1,
        0x11,
        &[],
    ));
    let tcp_dns_c = Bytes::from(build_ipv4_tcp_packet(
        client4,
        50003,
        dns_dst4,
        DNS_PORT,
        700,
        1,
        0x18,
        &[0x22; 200],
    ));

    let client6: Ipv6Addr = "fd32:4::2".parse().unwrap();
    let server6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let v6_bulk_1 = build_ipv6_tcp_packet(client6, 60001, server6, 443, 9000, 0x10, &[0xcc; 1000]);
    let v6_bulk_2_ack = build_ipv6_tcp_packet(client6, 60001, server6, 443, 10000, 0x10, &[]);
    let v6_udp = build_ipv6_udp_packet(client6, 60002, server6, 3478, b"v6-udp").unwrap();

    let mut batch = InboundPacketBatch::default();
    for pkt in [
        bulk_a1.clone(),
        bulk_a2.clone(),
        udp_voice.clone(),
        udp_dns.clone(),
        interactive_b1.clone(),
        interactive_b2.clone(),
        bulk_a3_ack.clone(),
        bulk_a4_fin.clone(),
        tcp_dns_c.clone(),
        v6_bulk_1.clone(),
        v6_bulk_2_ack.clone(),
        v6_udp.clone(),
    ] {
        batch.push(pkt);
    }

    let ordered: Vec<Bytes> = batch.drain_prioritized().collect();
    assert_eq!(ordered.len(), 12);

    // First 6 packets must be the interactive set in arrival order.
    assert_eq!(
        &ordered[..6],
        &[
            udp_voice,
            udp_dns,
            interactive_b1.clone(),
            interactive_b2.clone(),
            tcp_dns_c,
            v6_udp,
        ]
    );
    // Remaining 6 packets must be the bulk flows with strict per-flow order intact.
    assert_eq!(
        &ordered[6..],
        &[
            bulk_a1.clone(),
            bulk_a2.clone(),
            bulk_a3_ack.clone(),
            bulk_a4_fin.clone(),
            v6_bulk_1,
            v6_bulk_2_ack,
        ]
    );

    let flow_a_seqs: Vec<u32> = ordered
        .iter()
        .filter(|pkt| pkt[0] >> 4 == 4 && pkt[9] == TCP_PROTOCOL && pkt[19] == 10)
        .map(|pkt| ipv4_tcp_sequence(pkt).unwrap())
        .collect();
    assert_eq!(flow_a_seqs, vec![1000, 2400, 3800, 3800]);
    assert_eq!(ordered[8][33], 0x10, "Flow A ACK stays ahead of Flow A FIN");
    assert_eq!(ordered[9][33], 0x11);
}

#[test]
fn upload_pacer_preserves_uncontended_peak_burst_and_throttles_contended_bulk_flows() {
    let policy = DEFAULT_TCP_UPLOAD_BRIDGE_POLICY;
    let hard_limit = DESKTOP_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes;
    let t0 = StdInstant::now();
    let mut pacer = UploadPacer::new(t0);

    // 1. Uncontended single bulk flow retains full 64 KiB coalesce and full 2 MiB batch.
    let uncontended = pacer.evaluate(
        t0,
        policy,
        512 * 1024,
        hard_limit,
        512 * 1024,
        Duration::from_millis(2),
    );
    assert!(!uncontended.paced);
    assert_eq!(uncontended.coalesce_bytes, TCP_BRIDGE_COALESCE_BYTES);
    assert_eq!(uncontended.max_batch_bytes, policy.max_batch_bytes);

    // 2. Small interactive TCP flow retains full immediate headroom even at 90% global load.
    let interactive = pacer.evaluate(
        t0,
        policy,
        hard_limit * 9 / 10,
        hard_limit,
        4 * 1024,
        Duration::from_millis(120),
    );
    assert!(!interactive.paced);
    assert_eq!(interactive.coalesce_bytes, TCP_BRIDGE_COALESCE_BYTES);
    assert_eq!(interactive.max_batch_bytes, policy.max_batch_bytes);

    // 3. Global upload pressure > 50% steps bulk flow down to moderate coalesce/batch.
    let moderate = pacer.evaluate(
        t0,
        policy,
        hard_limit * 6 / 10,
        hard_limit,
        256 * 1024,
        Duration::from_millis(5),
    );
    assert!(moderate.paced);
    assert_eq!(
        moderate.coalesce_bytes,
        UPLOAD_PACER_MODERATE_COALESCE_BYTES
    );
    assert!(moderate.max_batch_bytes <= UPLOAD_PACER_MODERATE_BATCH_BYTES);

    // 4. Severe global pressure (> 75%) tightens further to 16 KiB coalesce / 64 KiB batch.
    let severe = pacer.evaluate(
        t0,
        policy,
        hard_limit * 8 / 10,
        hard_limit,
        256 * 1024,
        Duration::from_millis(5),
    );
    assert!(severe.paced);
    assert_eq!(severe.coalesce_bytes, UPLOAD_PACER_MIN_COALESCE_BYTES);
    assert!(severe.max_batch_bytes <= UPLOAD_PACER_MIN_BATCH_BYTES);

    // Consuming tokens on immediate back-to-back writes smoothly clamps burst size to coalesce_bytes.
    pacer.record_written(UPLOAD_PACER_MODERATE_BATCH_BYTES, true);
    let back_to_back = pacer.evaluate(
        t0,
        policy,
        hard_limit * 8 / 10,
        hard_limit,
        256 * 1024,
        Duration::from_millis(5),
    );
    assert!(back_to_back.paced);
    assert_eq!(
        back_to_back.max_batch_bytes,
        UPLOAD_PACER_MIN_COALESCE_BYTES
    );

    // 5. CoDel sojourn check: single bulk flow with standing queue (>= 20ms, then >= 80ms)
    // is paced even when global upload utilization is low.
    let t1 = t0 + Duration::from_millis(100);
    let mut sojourn_pacer = UploadPacer::new(t1);
    let codel_moderate = sojourn_pacer.evaluate(
        t1,
        policy,
        700 * 1024,
        hard_limit,
        700 * 1024,
        Duration::from_millis(25),
    );
    assert!(codel_moderate.paced);
    assert_eq!(
        codel_moderate.coalesce_bytes,
        UPLOAD_PACER_MODERATE_COALESCE_BYTES
    );
    let codel_severe = sojourn_pacer.evaluate(
        t1,
        policy,
        700 * 1024,
        hard_limit,
        700 * 1024,
        Duration::from_millis(90),
    );
    assert!(codel_severe.paced);
    assert_eq!(codel_severe.coalesce_bytes, UPLOAD_PACER_MIN_COALESCE_BYTES);
    assert!(codel_severe.max_batch_bytes <= UPLOAD_PACER_MIN_BATCH_BYTES);

    // 6. Recovery: when sojourn and global pressure subside, full burst resumes immediately.
    let recovered = sojourn_pacer.evaluate(
        t1 + Duration::from_millis(50),
        policy,
        256 * 1024,
        hard_limit,
        256 * 1024,
        Duration::from_millis(2),
    );
    assert!(!recovered.paced);
    assert_eq!(recovered.coalesce_bytes, TCP_BRIDGE_COALESCE_BYTES);
    assert_eq!(recovered.max_batch_bytes, policy.max_batch_bytes);
}

#[tokio::test]
async fn upload_pacer_throttles_coalesced_bridge_writes_under_contention_but_keeps_uncontended_full_batch(
) {
    #[derive(Default)]
    struct RecordingWrite {
        write_sizes: Vec<usize>,
        flushes: usize,
    }

    impl AsyncWrite for RecordingWrite {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.write_sizes.push(buf.len());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let policy = DEFAULT_TCP_UPLOAD_BRIDGE_POLICY;
    let hard_limit = DESKTOP_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes;
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        443,
        RoutingNetwork::Tcp,
    );
    let tun = TunEndpoint::new(xray_tun::TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    // Uncontended bulk flow: 8 x 32 KiB = 256 KiB coalesced into 4 x 64 KiB writes in one batch.
    let uncontended_state = Arc::new(TcpUploadBufferState::with_hard_limit(hard_limit));
    let uncontended_flow = Arc::new(AtomicUsize::new(0));
    let now = StdInstant::now();
    let (tx, mut rx) = mpsc::channel(16);
    for _ in 0..7 {
        let res = TcpUploadReservation::for_flow(
            Arc::clone(&uncontended_state),
            Some(Arc::clone(&uncontended_flow)),
            32 * 1024,
        );
        tx.try_send(StackToRemoteData::tracked_at(
            Bytes::from(vec![0x5a; 32 * 1024]),
            res,
            now,
        ))
        .unwrap();
    }
    let first = StackToRemoteData::tracked_at(
        Bytes::from(vec![0x5a; 32 * 1024]),
        TcpUploadReservation::for_flow(
            Arc::clone(&uncontended_state),
            Some(Arc::clone(&uncontended_flow)),
            32 * 1024,
        ),
        now,
    );
    let mut writer = RecordingWrite::default();
    let mut batch = BytesMut::new();
    let mut reservations = Vec::new();
    let mut pacer = UploadPacer::new(now);
    write_stack_batch_to_remote_with_pacer(
        &mut writer,
        &target,
        Some("proxy"),
        first,
        &mut rx,
        &tun,
        policy,
        &mut batch,
        &mut reservations,
        None,
        Some(&mut pacer),
    )
    .await
    .unwrap();
    assert_eq!(writer.write_sizes, vec![64 * 1024; 4]);
    assert_eq!(writer.flushes, 1);
    assert!(rx.is_empty());

    // Contended bulk flow (> 75% global upload budget): 16 x 16 KiB = 256 KiB queued,
    // paced down to 64 KiB batch written as 4 x 16 KiB slices with immediate flush & release.
    let contended_state = Arc::new(TcpUploadBufferState::with_hard_limit(hard_limit));
    let _other_bulk =
        TcpUploadReservation::for_flow(Arc::clone(&contended_state), None, hard_limit * 8 / 10);
    let contended_flow = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::channel(32);
    for _ in 0..15 {
        let res = TcpUploadReservation::for_flow(
            Arc::clone(&contended_state),
            Some(Arc::clone(&contended_flow)),
            16 * 1024,
        );
        tx.try_send(StackToRemoteData::tracked_at(
            Bytes::from(vec![0x7b; 16 * 1024]),
            res,
            now,
        ))
        .unwrap();
    }
    let first = StackToRemoteData::tracked_at(
        Bytes::from(vec![0x7b; 16 * 1024]),
        TcpUploadReservation::for_flow(
            Arc::clone(&contended_state),
            Some(Arc::clone(&contended_flow)),
            16 * 1024,
        ),
        now,
    );
    let mut writer = RecordingWrite::default();
    let mut pacer = UploadPacer::new(now);
    write_stack_batch_to_remote_with_pacer(
        &mut writer,
        &target,
        Some("proxy"),
        first,
        &mut rx,
        &tun,
        policy,
        &mut batch,
        &mut reservations,
        None,
        Some(&mut pacer),
    )
    .await
    .unwrap();
    assert_eq!(
        writer.write_sizes,
        vec![UPLOAD_PACER_MIN_COALESCE_BYTES; 4],
        "contended bulk upload must coalesce at 16 KiB and cap batch at 64 KiB"
    );
    assert_eq!(writer.flushes, 1);
    assert_eq!(
        contended_flow.load(Ordering::SeqCst),
        12 * 16 * 1024,
        "flushed batch immediately releases its upload reservations"
    );
}

#[test]
fn read_socket_data_to_remote_prioritizes_interactive_flow_ahead_of_bulk_under_contention() {
    use super::tests::{build_ipv4_tcp_packet, ipv4_tcp_sequence};

    let tun = TunEndpoint::new(xray_tun::TunConfig {
        mtu: 1500,
        queue_depth: 16,
    });
    let client_ip = Ipv4Addr::new(10, 10, 0, 2);
    let server_ip = Ipv4Addr::new(192, 0, 2, 50);
    let mut device = PacketDevice::new(1500);
    let mut iface = Interface::new(
        InterfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        Instant::now(),
    );
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());

    let establish = |sockets: &mut SocketSet<'static>,
                     iface: &mut Interface,
                     device: &mut PacketDevice,
                     client_port: u16,
                     server_port: u16,
                     payloads: &[&[u8]]|
     -> SocketHandle {
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; DESKTOP_TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        sockets
            .get_mut::<tcp::Socket>(handle)
            .listen(IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port))
            .unwrap();
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            1000,
            0,
            0x02,
            &[],
        )));
        iface.poll(Instant::now(), device, sockets);
        let server_seq = ipv4_tcp_sequence(&device.pop_outbound().unwrap()).unwrap();
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            1001,
            server_seq + 1,
            0x10,
            &[],
        )));
        iface.poll(Instant::now(), device, sockets);
        let mut seq = 1001u32;
        for chunk in payloads {
            device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                server_ip,
                server_port,
                seq,
                server_seq + 1,
                0x18,
                chunk,
            )));
            seq += chunk.len() as u32;
            iface.poll(Instant::now(), device, sockets);
        }
        while device.pop_outbound().is_some() {}
        handle
    };

    // Bulk flow queues 48 KiB (36 segments x 1400B); interactive flow queues 128B.
    let bulk_seg = [0xaa; 1400];
    let bulk_payloads: Vec<&[u8]> = vec![&bulk_seg; 36];
    let bulk_handle = establish(
        &mut sockets,
        &mut iface,
        &mut device,
        40001,
        443,
        &bulk_payloads,
    );
    let interactive_payload = [0x55; 128];
    let interactive_handle = establish(
        &mut sockets,
        &mut iface,
        &mut device,
        40002,
        22,
        &[&interactive_payload],
    );

    let (bulk_tx, mut bulk_rx) = mpsc::channel(16);
    let (inter_tx, mut inter_rx) = mpsc::channel(16);
    let mut flows = HashMap::from([
        (
            bulk_handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(bulk_tx),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::new(AtomicUsize::new(64 * 1024)),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        ),
        (
            interactive_handle,
            TcpFlow {
                generation: 2,
                to_remote: Some(inter_tx),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
                recv_buffer_idle_since: None,
                tx_bytes: 0,
                rx_bytes: 0,
                hot_send_extra: 0,
                hot_recv_extra: 0,
                recv_window_limit: 0,
            },
        ),
    ]);

    // Leave only 128 bytes in the global upload budget under heavy contention.
    let mut budget = FlowBudgetState::new(LOW_MEMORY_FLOW_BUDGET_POLICY);
    let _tight = budget
        .reserve_pending_upload(budget.hard_total_bytes() - 128, None)
        .unwrap();

    read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);

    let interactive_msg = inter_rx
        .try_recv()
        .expect("interactive flow must receive the scarce upload budget ahead of bulk flow");
    assert_eq!(interactive_msg.data.as_ref(), &interactive_payload);
    assert!(
        bulk_rx.try_recv().is_err(),
        "bulk flow must wait behind interactive flow when global upload budget is tight"
    );
    drop(interactive_msg);
    drop(_tight);

    // Under > 50% contention with ample remaining budget, bulk read is capped at 32 KiB per tick
    // and arms `capacity_waiting` so it immediately resumes once reservations release.
    let _contended = budget
        .reserve_pending_upload(budget.hard_total_bytes() * 6 / 10, None)
        .unwrap();
    read_socket_data_to_remote(&tun, &mut sockets, &mut flows, &mut budget);
    assert!(
        budget.tcp_upload.capacity_waiting.load(Ordering::SeqCst),
        "paused bulk flow must arm capacity_waiting to prevent any wakeup stall"
    );
    let mut bulk_drained = 0usize;
    while let Ok(msg) = bulk_rx.try_recv() {
        bulk_drained += msg.data.len();
    }
    assert_eq!(
        bulk_drained, UPLOAD_PACER_CONTENDED_STACK_READ_BYTES,
        "contended bulk flow must cap single-tick stack read to 32 KiB"
    );
    assert!(
        !budget.tcp_upload.capacity_waiting.load(Ordering::SeqCst),
        "releasing the flushed bulk reservation must fire and clear capacity_waiting"
    );
}
