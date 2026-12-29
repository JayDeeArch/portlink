#![cfg(all(feature = "server", feature = "client"))]

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use portlink::client::session::run_client;
use portlink::config::{
    AclConfig, ClientConfig, ClientCoreConfig, SecretString, ServerConfig, StaticClientConfig,
    StaticForwardConfig, generate_client_token,
};
use portlink::proto::{MAX_UDP_PAYLOAD, Proto, ProxyProtocol};
use portlink::server::RunningServer;

struct TestHarness {
    server: RunningServer,
    token: String,
    _tmp: tempfile::TempDir,
}

async fn start_test_server(
    forwards: Vec<StaticForwardConfig>,
    max_udp_flows_per_rule: u32,
) -> TestHarness {
    let tmp = tempfile::tempdir().unwrap();
    let token = generate_client_token("client1").unwrap();

    let mut cfg = ServerConfig::default();
    cfg.server.control_bind = "127.0.0.1:0".parse().unwrap();
    cfg.web.bind = "127.0.0.1:0".parse().unwrap();
    cfg.server.data_dir = tmp.path().to_path_buf();
    cfg.limits.max_udp_flows_per_rule = max_udp_flows_per_rule;
    cfg.clients.push(StaticClientConfig {
        id: "client1".into(),
        name: "home".into(),
        token: SecretString::new(token.clone()),
        enabled: true,
    });
    cfg.forwards = forwards;
    cfg.validate().unwrap();

    let shutdown = CancellationToken::new();
    let server = RunningServer::start(cfg, shutdown).await.unwrap();
    TestHarness {
        server,
        token,
        _tmp: tmp,
    }
}

fn make_client_config(control_addr: SocketAddr, token: &str, fingerprint: &str) -> ClientConfig {
    ClientConfig {
        client: ClientCoreConfig {
            server: control_addr.to_string(),
            token: SecretString::new(token),
            server_fingerprint: Some(fingerprint.to_owned()),
            worker_threads: 2,
            dial_timeout_secs: 5,
            exit_on_revoke: true,
            ..Default::default()
        },
        acl: AclConfig::default(),
    }
}

async fn wait_until_online(server: &RunningServer, client_id: &str) {
    for _ in 0..100 {
        if server.registry.get_session(client_id).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("client '{client_id}' did not come online in time");
}

async fn udp_rule(id: &str, target: &UdpSocket, idle_secs: u32) -> StaticForwardConfig {
    let addr = target.local_addr().unwrap();
    let public = UdpSocket::bind((addr.ip(), 0)).await.unwrap();
    StaticForwardConfig {
        id: id.into(),
        client_id: "client1".into(),
        name: id.into(),
        proto: Proto::Udp,
        bind_addr: addr.ip(),
        public_port: public.local_addr().unwrap().port(),
        target_host: addr.ip().to_string(),
        target_port: addr.port(),
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: Some(idle_secs),
        unbind_when_offline: false,
        enabled: true,
    }
}

#[tokio::test]
async fn udp_echo_multiple_peers_and_early_burst() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fwd = udp_rule("fwd_udp", &target, 30).await;
    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = target.recv_from(&mut buf).await {
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    let harness = start_test_server(vec![fwd], 64).await;
    let public_addr = harness.server.forward_manager.udp_addr("fwd_udp").unwrap();

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));
    wait_until_online(&harness.server, "client1").await;

    let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Send an immediate 5-packet burst from peer A before OpenOk completes.
    for i in 0..5 {
        let msg = format!("burst-{i}");
        peer_a.send_to(msg.as_bytes(), public_addr).await.unwrap();
    }
    peer_b.send_to(b"hello-b", public_addr).await.unwrap();

    let mut received_a = Vec::new();
    let mut buf = [0u8; 1024];
    for _ in 0..5 {
        let (n, from) = tokio::time::timeout(Duration::from_secs(3), peer_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, public_addr);
        received_a.push(String::from_utf8(buf[..n].to_vec()).unwrap());
    }
    assert_eq!(
        received_a,
        vec!["burst-0", "burst-1", "burst-2", "burst-3", "burst-4"]
    );

    let (nb, from_b) = tokio::time::timeout(Duration::from_secs(3), peer_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from_b, public_addr);
    assert_eq!(&buf[..nb], b"hello-b");

    // Shut down while the two real UDP flows are still active. The server
    // must release the listener and reap both flow tasks within its grace.
    let rule_stats = harness.server.stats.rule("fwd_udp");
    assert_eq!(rule_stats.active_udp_flows.load(Ordering::Relaxed), 2);
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
    assert_eq!(rule_stats.active_udp_flows.load(Ordering::Relaxed), 0);
    let rebound = UdpSocket::bind(public_addr).await.unwrap();
    assert_eq!(rebound.local_addr().unwrap(), public_addr);
    target_task.abort();
    client_sd.cancel();
    let _ = client_task.await;
}

#[tokio::test]
async fn udp_flow_cap_and_idle_expiry() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fwd = udp_rule("fwd_cap", &target, 1).await;
    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = target.recv_from(&mut buf).await {
            let _ = target.send_to(&buf[..n], peer).await;
        }
    });

    // Cap at 2 concurrent UDP flows
    let harness = start_test_server(vec![fwd], 2).await;
    let public_addr = harness.server.forward_manager.udp_addr("fwd_cap").unwrap();

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));
    wait_until_online(&harness.server, "client1").await;

    let p1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let p3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Queue all peers before yielding the single-threaded runtime. Pending
    // opens must occupy slots even before their flow tasks are first polled.
    for peer in [&p1, &p2, &p3] {
        peer.writable().await.unwrap();
    }
    p1.try_send_to(b"one", public_addr).unwrap();
    p2.try_send_to(b"two", public_addr).unwrap();
    p3.try_send_to(b"three", public_addr).unwrap();
    p1.try_send_to(b"again", public_addr).unwrap();

    let mut buf = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"one");

    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p2.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"two");

    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p1.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"again");

    let rule_stats = harness.server.stats.rule("fwd_cap");
    assert_eq!(rule_stats.total_udp_flows.load(Ordering::Relaxed), 2);
    assert_eq!(rule_stats.active_udp_flows.load(Ordering::Relaxed), 2);
    assert_eq!(
        rule_stats
            .udp_packets_dropped_flow_cap
            .load(Ordering::Relaxed),
        1
    );

    // Wait for 1s idle timeout + 1s sweeper tick to expire both flows
    let mut expired = false;
    for _ in 0..40 {
        if rule_stats.active_udp_flows.load(Ordering::Relaxed) == 0 {
            expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(expired, "UDP flows did not expire after idle timeout");

    // After expiry, p3 can now establish a new flow
    p3.send_to(b"three-after", public_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), p3.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"three-after");
    assert_eq!(rule_stats.total_udp_flows.load(Ordering::Relaxed), 3);

    target_task.abort();
    client_sd.cancel();
    let _ = client_task.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn udp_metrics_distinguish_oversized_packets_from_offline_drops() {
    let target = UdpSocket::bind("[::1]:0").await.unwrap();
    let fwd = udp_rule("fwd_drops", &target, 30).await;
    let harness = start_test_server(vec![fwd], 1).await;
    let public = harness
        .server
        .forward_manager
        .udp_addr("fwd_drops")
        .unwrap();
    let stats = harness.server.stats.rule("fwd_drops");
    let peer = UdpSocket::bind("[::1]:0").await.unwrap();
    peer.send_to(&vec![1; MAX_UDP_PAYLOAD + 1], public)
        .await
        .unwrap();
    peer.send_to(b"one", public).await.unwrap();
    peer.send_to(b"two", public).await.unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        while stats.udp_packets_dropped_offline.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(stats.total_udp_flows.load(Ordering::Relaxed), 0);
        let mut stream = TcpStream::connect(harness.server.web_addr).await.unwrap();
        stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"));
        for (reason, count) in [("offline", 2), ("oversize", 1), ("flow_cap", 0)] {
            let expected = format!(
                "portlink_udp_packets_dropped_total{{rule_id=\"fwd_drops\",reason=\"{reason}\"}} {count}"
            );
            assert!(reply.lines().any(|line| line == expected), "missing {expected}");
        }
    })
    .await
    .unwrap();
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn udp_ipv6_drops_oversized_datagrams_without_truncating_or_closing_the_flow() {
    let target = UdpSocket::bind("[::1]:0").await.unwrap();
    let fwd = udp_rule("fwd_v6", &target, 30).await;
    let harness = start_test_server(vec![fwd], 1).await;
    let public = harness.server.forward_manager.udp_addr("fwd_v6").unwrap();
    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let shutdown = CancellationToken::new();
    let client = tokio::spawn(run_client(client_cfg, shutdown.clone()));
    wait_until_online(&harness.server, "client1").await;

    let peer = UdpSocket::bind("[::1]:0").await.unwrap();
    let oversize = vec![0xAA; MAX_UDP_PAYLOAD + 1];
    let valid = vec![0xBB; MAX_UDP_PAYLOAD];
    let mut buf = vec![0; MAX_UDP_PAYLOAD + 1];
    tokio::time::timeout(Duration::from_secs(5), async {
        // IPv6 permits larger datagrams than the wire protocol supports.
        // In both directions only the following intact payload may arrive.
        peer.send_to(&oversize, public).await.unwrap();
        peer.send_to(&valid, public).await.unwrap();
        let (n, client_addr) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, valid.len());
        assert!(buf[..n] == valid);

        target.send_to(&oversize, client_addr).await.unwrap();
        target.send_to(&valid, client_addr).await.unwrap();
        let (n, from) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, public);
        assert_eq!(n, valid.len());
        assert!(buf[..n] == valid);

        peer.send_to(&[], public).await.unwrap();
        assert_eq!(target.recv_from(&mut buf).await.unwrap(), (0, client_addr));
    })
    .await
    .unwrap();
    shutdown.cancel();
    let _ = client.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn proto_both_forwards_tcp_and_udp_on_same_port() {
    let tcp_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp_target.local_addr().unwrap().port();
    let udp_target = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();

    let tcp_task = tokio::spawn(async move {
        let (mut s, _) = tcp_target.accept().await.unwrap();
        let _ = s.write_all(b"tcp-both").await;
        let _ = s.shutdown().await;
    });
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((n, peer)) = udp_target.recv_from(&mut buf).await {
            let _ = udp_target.send_to(&buf[..n], peer).await;
        }
    });

    // Find a port free for both TCP and UDP
    let pub_port = {
        let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
        t.local_addr().unwrap().port()
    };

    let fwd = StaticForwardConfig {
        id: "fwd_both".into(),
        client_id: "client1".into(),
        name: "both".into(),
        proto: Proto::Both,
        bind_addr: "127.0.0.1".parse().unwrap(),
        public_port: pub_port,
        target_host: "127.0.0.1".into(),
        target_port: port,
        proxy_protocol: ProxyProtocol::Off,
        allow_cidrs: vec![],
        max_conns: None,
        udp_idle_secs: Some(30),
        unbind_when_offline: false,
        enabled: true,
    };

    let harness = start_test_server(vec![fwd], 16).await;
    let tcp_addr = harness.server.forward_manager.tcp_addr("fwd_both").unwrap();
    let udp_addr = harness.server.forward_manager.udp_addr("fwd_both").unwrap();
    assert_eq!(tcp_addr, udp_addr);

    let client_cfg = make_client_config(
        harness.server.control_addr,
        &harness.token,
        &harness.server.spki_fingerprint,
    );
    let client_sd = CancellationToken::new();
    let client_task = tokio::spawn(run_client(client_cfg, client_sd.clone()));
    wait_until_online(&harness.server, "client1").await;

    let mut ts = TcpStream::connect(tcp_addr).await.unwrap();
    let mut tout = String::new();
    ts.read_to_string(&mut tout).await.unwrap();
    assert_eq!(tout, "tcp-both");

    let us = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    us.send_to(b"udp-both", udp_addr).await.unwrap();
    let mut ubuf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), us.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ubuf[..n], b"udp-both");

    tcp_task.await.unwrap();
    udp_task.await.unwrap();
    client_sd.cancel();
    let _ = client_task.await;
    harness
        .server
        .shutdown_and_wait(Duration::from_secs(2))
        .await;
}
