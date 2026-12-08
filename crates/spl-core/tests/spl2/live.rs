//! Synthetic protocol peer. The ordinary test runs direct and byte-forwarded
//! handshakes. Set `SPL2_LISTEN` and `SPL2_CERT_OUT` for native-device exercises.
use super::*;
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair},
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const ALPN: &[u8] = b"solstone-spl/2";
type HomeWire = StreamOwned<ServerConnection, TcpStream>;
type DeviceWire = StreamOwned<ClientConnection, TcpStream>;
type Rows = Arc<Mutex<BTreeMap<Bytes, (Keys, Option<Bytes>)>>>;

fn exporter(
    conn: &rustls::ConnectionCommon<impl rustls::SideData>,
    label: &[u8],
    ctx: &[u8],
) -> Bytes {
    conn.export_keying_material([0; 32], label, Some(ctx))
        .unwrap()
        .to_vec()
}
fn take(io: &mut impl Read, n: usize) -> Bytes {
    let mut out = vec![0; n];
    io.read_exact(&mut out).unwrap();
    out
}
fn send(io: &mut impl Write, data: &[u8]) {
    io.write_all(data).unwrap();
    io.flush().unwrap();
}
fn send_mux(io: &mut impl Write, stream: u32, flags: u8, content: &[u8]) {
    let mut header = stream.to_be_bytes().to_vec();
    header.push(flags);
    header.extend(&u32::try_from(content.len()).unwrap().to_be_bytes()[1..]);
    send(io, &[header.as_slice(), content].concat());
}
fn read_mux(io: &mut impl Read, stream: u32, flags: u8) -> Bytes {
    let hdr = take(io, 8);
    assert_eq!(hdr[..4], stream.to_be_bytes());
    assert_eq!(hdr[4], flags);
    let size = u32::from_be_bytes([0, hdr[5], hdr[6], hdr[7]]) as usize;
    assert!(size < 65536);
    take(io, size)
}
fn http(line: &str, body: &[u8], ctype: &str) -> Bytes {
    [
        format!(
            "{line}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
        body,
    ]
    .concat()
}
fn body<'a>(bytes: &'a [u8], start: &str) -> &'a [u8] {
    assert!(bytes.starts_with(start.as_bytes()));
    let i = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    &bytes[i + 4..]
}
fn pem(name: &str, bytes: &[u8]) -> String {
    use base64::Engine;
    format!(
        "-----BEGIN {name}-----\n{}\n-----END {name}-----",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}
fn signed_identity(f: &J, label: &[u8], cb: &[u8], w: &[u8]) -> Bytes {
    let mut scalar = [0; 32];
    scalar[31] = 1; // public synthetic fixture, generator point
    let spki = b(f, "spki");
    let key = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &scalar,
        &spki[26..],
    )
    .unwrap();
    key.sign(&SystemRandom::new(), &fields(&[label, cb, w]))
        .unwrap()
        .as_ref()
        .to_vec()
}
fn home_pair(wire: &mut HomeWire, fixture: &J, rows: &Rows, cb: &[u8], group: &str) {
    let w = take(wire, 16);
    let tc = take(wire, 32);
    let mut relay_w = b(fixture, "w");
    relay_w[15] ^= 1;
    let ver = if w == b(fixture, "w") {
        7
    } else {
        assert_eq!(w, relay_w);
        8
    };
    let root = extract(b"solstone/spl/pair/v2", &b(fixture, "psec"));
    assert_eq!(
        tc,
        mac(
            &expand(&root, &fields(&[b"device"])),
            &fields(&[b"solstone/spl/pair/device/v2", &[ver], cb])
        )
    );
    let id = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
        .unwrap()
        .expose()
        .to_vec();
    let sig = signed_identity(fixture, b"solstone/spl/pair/ident/v2", cb, &w);
    let ca = b(fixture, "ca");
    let bundle = if ver == 8 {
        b(fixture, "relay_access")
    } else {
        vec![]
    };
    let encoded_body = [id.as_slice(), &fields(&[&ca, &sig, &bundle])].concat();
    let home_tag = mac(
        &expand(&root, &fields(&[b"home"])),
        &fields(&[b"solstone/spl/pair/home/v2", cb, &tc, &h(&encoded_body)]),
    );
    send(wire, &framed(18, &[&fields(&[&encoded_body]), &home_tag]));
    let request = read_mux(wire, 1, 7);
    let csr = b(fixture, "csr");
    let json: J =
        serde_json::from_slice(body(&request, "POST /app/network/pair HTTP/1.1\r\n")).unwrap();
    assert_eq!(json["csr"], pem("CERTIFICATE REQUEST", &csr));
    let (_, req) = X509CertificationRequest::from_der(&csr).unwrap();
    req.verify_signature().unwrap();
    let leaf = b(fixture, "leaf");
    let cid = h(&leaf);
    let response = json!({"client_cert":pem("CERTIFICATE",&leaf),"cid":format!("sha256:{}",hex::encode(&cid))});
    send_mux(
        wire,
        1,
        6,
        &http(
            "HTTP/1.1 200 OK",
            response.to_string().as_bytes(),
            "application/json",
        ),
    );
    let ctx = h(&fields(&[&tc, &h(&encoded_body), &csr]));
    let ek = exporter(&wire.conn, b"EXPERIMENTAL-solstone-spl-kdf-v2", &ctx);
    let keys = generation(&extract(&ek, &b(fixture, "psec")), &jid(fixture), &id, &cid);
    let commit = read_mux(wire, 3, 7);
    assert_eq!(
        body(&commit, "POST /app/network/pair/commit HTTP/1.1\r\n"),
        framed(
            19,
            &[&mac(
                &keys["d2h"],
                &fields(&[b"solstone/spl/commit/v2", cb])
            )]
        )
    );
    rows.lock().unwrap().insert(id.clone(), (keys, None));
    send_mux(
        wire,
        3,
        6,
        &http("HTTP/1.1 204 No Content", &[], "application/octet-stream"),
    );
    println!(
        "RECEIPT {}",
        json!({"role":"home","stage":"pair","kind":ver,"id":hex::encode(id),"group":group,"alpn":"solstone-spl/2","cb":hex::encode(h(cb)),"ekdf":hex::encode(h(&ek))})
    );
}
fn home(mut wire: HomeWire, f: &J, rows: &Rows) {
    while wire.conn.is_handshaking() {
        wire.conn.complete_io(&mut wire.sock).unwrap();
    }
    assert_eq!(wire.conn.alpn_protocol(), Some(ALPN));
    assert_eq!(
        wire.conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert!(wire.conn.peer_certificates().is_none());
    let cb = exporter(&wire.conn, b"EXPORTER-Channel-Binding", &[]);
    let group = format!(
        "{:?}",
        wire.conn.negotiated_key_exchange_group().unwrap().name()
    );
    match take(&mut wire, 1)[0] {
        0x11 => home_pair(&mut wire, f, rows, &cb, &group),
        1 => {
            let auth = framed(1, &[&take(&mut wire, 50)]);
            let id = &auth[3..19];
            let mut store = rows.lock().unwrap();
            let (keys, parent) = store.get(id).unwrap().clone();
            verify_auth(&keys, id, &cb, &auth).unwrap();
            send(&mut wire, &verdict(&keys, id, &cb, &auth, 0));
            if auth[2] == 1 {
                assert!(parent.is_none());
                let signature = signed_identity(f, b"solstone/spl/move/ident/v2", &cb, id);
                let identity = framed(0x33, &[&fields(&[&signature])]);
                send(&mut wire, &identity);
                assert_eq!(take(&mut wire, 1), [0x31]);
                let op = take(&mut wire, 16);
                let nd = take(&mut wire, 32);
                let csr = read_field(&mut wire);
                assert_eq!(csr, b(f, "new_csr"));
                let (_, request) = X509CertificationRequest::from_der(&csr).unwrap();
                request.verify_signature().unwrap();
                let successor = aws_lc_rs::rand::generate::<[u8; 16]>(&SystemRandom::new())
                    .unwrap()
                    .expose();
                let nonce = aws_lc_rs::rand::generate::<[u8; 32]>(&SystemRandom::new())
                    .unwrap()
                    .expose();
                let leaf = b(f, "new_leaf");
                let child = child_keys(f, &keys["kmig"], &op, &nd, &nonce, &successor, &leaf);
                store.insert(successor.to_vec(), (child, Some(id.to_vec())));
                send(
                    &mut wire,
                    &framed(0x32, &[&op, &successor, &nonce, &fields(&[&leaf])]),
                );
                println!(
                    "RECEIPT {}",
                    json!({"role":"home","stage":"move","id":hex::encode(id),"successor":hex::encode(successor),"cb":hex::encode(h(&cb)),"identity":hex::encode(h(&identity)),"decision":"send_move","group":group})
                );
            } else if let Some(parent) = parent {
                store.remove(&parent).unwrap();
                store.remove(id).unwrap();
                println!(
                    "RECEIPT {}",
                    json!({"role":"home","stage":"successor","id":hex::encode(parent),"successor":hex::encode(id),"cb":hex::encode(h(&cb)),"group":group})
                );
            } else {
                println!(
                    "RECEIPT {}",
                    json!({"role":"home","stage":"auth","id":hex::encode(id),"group":group,"cb":hex::encode(h(&cb))})
                );
            }
        }
        other => panic!("unexpected first frame {other}"),
    }
    wire.conn.send_close_notify();
    wire.flush().unwrap();
}
fn device_config(cert: CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}
fn dial(config: &Arc<ClientConfig>, addr: &str, relay: bool) -> DeviceWire {
    let socket = if relay {
        let forward = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = forward.local_addr().unwrap();
        let upstream = TcpStream::connect(addr).unwrap();
        thread::spawn(move || {
            let (down, _) = forward.accept().unwrap();
            let (mut d, mut u) = (down.try_clone().unwrap(), upstream.try_clone().unwrap());
            thread::spawn(move || {
                let _ = std::io::copy(&mut d, &mut u);
                let _ = u.shutdown(Shutdown::Write);
            });
            let _ = std::io::copy(&mut &upstream, &mut &down);
            let _ = down.shutdown(Shutdown::Write);
        });
        TcpStream::connect(local).unwrap()
    } else {
        TcpStream::connect(addr).unwrap()
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut tls = StreamOwned::new(
        ClientConnection::new(config.clone(), "spl.local".try_into().unwrap()).unwrap(),
        socket,
    );
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).unwrap();
    }
    assert_eq!(tls.conn.alpn_protocol(), Some(ALPN));
    tls
}
fn read_field(wire: &mut impl Read) -> Bytes {
    let size = u16::from_be_bytes(take(wire, 2).try_into().unwrap());
    take(wire, usize::from(size))
}
fn child_keys(f: &J, mig: &[u8], op: &[u8], nd: &[u8], nh: &[u8], id: &[u8], leaf: &[u8]) -> Keys {
    let base = expand(
        &extract(&[nd, nh].concat(), mig),
        &fields(&[b"solstone/spl/rekey/v2", op, id]),
    );
    generation(&base, &jid(f), id, &h(leaf))
}
fn verify_pair_body(fixture: &J, answer: &[u8], w: &[u8], cb: &[u8], relay: bool) {
    let mut fields_in = &answer[16..];
    let mut read_v = || {
        let length = u16::from_be_bytes(fields_in[..2].try_into().unwrap()) as usize;
        let slice = &fields_in[2..2 + length];
        fields_in = &fields_in[2 + length..];
        slice
    };
    assert_eq!(read_v(), b(fixture, "ca"));
    let sig = read_v();
    let bundle = read_v();
    if relay {
        assert_eq!(
            checks::check(
                "relay_access",
                &json!({"bundle":hex::encode(bundle),"origin":"https://relay.example","jid":hex::encode(jid(fixture)),"now":1_800_000_000})
            ),
            json!({"usable":true})
        );
    } else {
        assert!(bundle.is_empty());
    }
    assert!(fields_in.is_empty());
    let spki = b(fixture, "spki");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[26..])
        .verify(&fields(&[b"solstone/spl/pair/ident/v2", cb, w]), sig)
        .unwrap();
}
fn rust_client(fixture: &J, config: &Arc<ClientConfig>, addr: &str, relay: bool) {
    let mut tls = dial(config, addr, relay);
    let cb = exporter(&tls.conn, b"EXPORTER-Channel-Binding", &[]);
    let mut w = b(fixture, "w");
    let ver = if relay {
        w[15] ^= 1;
        8
    } else {
        7
    };
    let root = extract(b"solstone/spl/pair/v2", &b(fixture, "psec"));
    let tc = mac(
        &expand(&root, &fields(&[b"device"])),
        &fields(&[b"solstone/spl/pair/device/v2", &[ver], &cb]),
    );
    send(&mut tls, &framed(17, &[&w, &tc]));
    assert_eq!(take(&mut tls, 1), [18]);
    let size = u16::from_be_bytes(take(&mut tls, 2).try_into().unwrap()) as usize;
    let answer = take(&mut tls, size);
    let tag = take(&mut tls, 32);
    assert_eq!(
        tag,
        mac(
            &expand(&root, &fields(&[b"home"])),
            &fields(&[b"solstone/spl/pair/home/v2", &cb, &tc, &h(&answer)])
        )
    );
    let id = &answer[..16];
    verify_pair_body(fixture, &answer, &w, &cb, relay);
    let csr = b(fixture, "csr");
    let request = json!({"csr":pem("CERTIFICATE REQUEST",&csr),"device_label":"synthetic"});
    send_mux(
        &mut tls,
        1,
        7,
        &http(
            "POST /app/network/pair HTTP/1.1",
            request.to_string().as_bytes(),
            "application/json",
        ),
    );
    let r = read_mux(&mut tls, 1, 6);
    let issued: J = serde_json::from_slice(body(&r, "HTTP/1.1 200 OK")).unwrap();
    assert_eq!(
        issued["client_cert"],
        pem("CERTIFICATE", &b(fixture, "leaf"))
    );
    let cid = h(&b(fixture, "leaf"));
    assert_eq!(issued["cid"], format!("sha256:{}", hex::encode(&cid)));
    let ctx = h(&fields(&[&tc, &h(&answer), &csr]));
    let ek = exporter(&tls.conn, b"EXPERIMENTAL-solstone-spl-kdf-v2", &ctx);
    let keys = generation(&extract(&ek, &b(fixture, "psec")), &jid(fixture), id, &cid);
    send_mux(
        &mut tls,
        3,
        7,
        &http(
            "POST /app/network/pair/commit HTTP/1.1",
            &framed(
                19,
                &[&mac(
                    &keys["d2h"],
                    &fields(&[b"solstone/spl/commit/v2", &cb]),
                )],
            ),
            "application/octet-stream",
        ),
    );
    assert!(read_mux(&mut tls, 3, 6).starts_with(b"HTTP/1.1 204"));
    println!(
        "RECEIPT {}",
        json!({"role":"rust","stage":"pair","kind":ver,"id":hex::encode(id),"cb":hex::encode(h(&cb)),"ekdf":hex::encode(h(&ek))})
    );
    drop(tls);
    let mut tls = dial(config, addr, relay);
    let cb = exporter(&tls.conn, b"EXPORTER-Channel-Binding", &[]);
    let a = proof_auth(&keys, id, &cb, 0);
    send(&mut tls, &a);
    let v = take(&mut tls, 34);
    assert_eq!(action(&keys, id, &cb, &a, &v), "admit");
    println!(
        "RECEIPT {}",
        json!({"role":"rust","stage":"auth","id":hex::encode(id),"cb":hex::encode(h(&cb))})
    );
    drop(tls);
    let move_key = keys["kmig"].clone();
    drop(keys);
    restored_client(fixture, config, addr, relay, id, &move_key);
}
fn restored_client(
    fixture: &J,
    config: &Arc<ClientConfig>,
    addr: &str,
    relay: bool,
    id: &[u8],
    move_key: &[u8],
) {
    let spki = b(fixture, "spki");
    let mut keys = Keys::new();
    for (name, label) in [
        ("md2h", "solstone/spl/move/d2h/v2"),
        ("mh2d", "solstone/spl/move/h2d/v2"),
        ("rm", "solstone/spl/revoked/move/v2"),
    ] {
        keys.insert(name.into(), expand(move_key, &fields(&[label.as_bytes()])));
    }

    let mut tls = dial(config, addr, relay);
    let cb = exporter(&tls.conn, b"EXPORTER-Channel-Binding", &[]);
    let a = proof_auth(&keys, id, &cb, 1);
    send(&mut tls, &a);
    assert_eq!(action(&keys, id, &cb, &a, &take(&mut tls, 34)), "move-only");
    assert_eq!(take(&mut tls, 1), [0x33]);
    let identity = framed(0x33, &[&fields(&[&read_field(&mut tls)])]);
    assert!(checks::move_identity(&identity, &cb, id, &spki));
    let op = b(fixture, "op");
    let nd = b(fixture, "nd");
    let csr = b(fixture, "new_csr");
    send(&mut tls, &framed(0x31, &[&op, &nd, &fields(&[&csr])]));
    let fixed = take(&mut tls, 65);
    let leaf = read_field(&mut tls);
    let response = [fixed.as_slice(), &fields(&[&leaf])].concat();
    assert!(checks::moved_check(&response, &op, &csr, &b(fixture, "ca")));
    let child = &fixed[17..33];
    let next = child_keys(fixture, move_key, &op, &nd, &fixed[33..65], child, &leaf);
    println!(
        "RECEIPT {}",
        json!({"role":"rust","stage":"move","id":hex::encode(id),"successor":hex::encode(child),"cb":hex::encode(h(&cb)),"identity":hex::encode(h(&identity)),"decision":"send_move"})
    );
    drop(tls);
    let mut tls = dial(config, addr, relay);
    let cb = exporter(&tls.conn, b"EXPORTER-Channel-Binding", &[]);
    let a = proof_auth(&next, child, &cb, 0);
    send(&mut tls, &a);
    assert_eq!(action(&next, child, &cb, &a, &take(&mut tls, 34)), "admit");
    println!(
        "RECEIPT {}",
        json!({"role":"rust","stage":"successor","id":hex::encode(id),"successor":hex::encode(child),"cb":hex::encode(h(&cb))})
    );
}
#[test]
fn live_spl2() {
    let fixture: J = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let mut f = fixture["fixture"].clone();
    let relay_case = fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "pair.relay")
        .unwrap();
    f["relay_access"] = relay_case["inputs"]["relay_bundle"].clone();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let cert = CertificateParams::new(vec!["spl.local".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .clone();
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    let mut config = ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let config = Arc::new(config);
    let rows = Rows::default();
    let listen = std::env::var("SPL2_LISTEN").ok();
    let l = TcpListener::bind(listen.as_deref().unwrap_or("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let remote = listen.is_some();
    let count = if remote {
        std::env::var("SPL2_CONNECTIONS").unwrap().parse().unwrap()
    } else {
        8
    };
    if remote {
        std::fs::write(std::env::var("SPL2_CERT_OUT").unwrap(), cert.as_ref()).unwrap();
        println!("READY {addr} {}", hex::encode(h(cert.as_ref())));
    }
    let sf = f.clone();
    let server = thread::spawn(move || {
        for _ in 0..count {
            let (sock, _) = l.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            home(
                StreamOwned::new(ServerConnection::new(config.clone()).unwrap(), sock),
                &sf,
                &rows,
            );
        }
        assert!(rows.lock().unwrap().is_empty());
    });
    if !remote {
        let config = device_config(cert);
        for relay in [false, true] {
            rust_client(&f, &config, &addr, relay);
        }
    }
    server.join().unwrap();
}

#[test]
fn credential_free_client_when_requested() {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let cert = CertificateParams::new(vec!["spl.local".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .der()
        .clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let request = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()
    .unwrap();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(request)
        .with_single_cert(
            vec![cert.clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = vec![ALPN.to_vec()];
    let server = Arc::new(server);
    let client = device_config(cert);
    for relay in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = server.clone();
        let peer = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
            assert_eq!(take(&mut stream, 1), [1]);
            assert!(
                stream
                    .conn
                    .peer_certificates()
                    .is_none_or(<[CertificateDer<'_>]>::is_empty)
            );
            send(&mut stream, &[1]);
        });
        let mut wire = dial(&client, &addr, relay);
        send(&mut wire, &[1]);
        assert_eq!(take(&mut wire, 1), [1]);
        peer.join().unwrap();
        println!(
            "CERT_REQUEST {} empty",
            if relay { "relay" } else { "direct" }
        );
    }
}
