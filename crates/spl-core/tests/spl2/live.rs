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
type Rows = Arc<Mutex<BTreeMap<Bytes, Keys>>>;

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
fn signed_identity(f: &J, cb: &[u8], w: &[u8]) -> Bytes {
    let mut scalar = [0; 32];
    scalar[31] = 1; // public synthetic fixture, generator point
    let spki = b(f, "spki");
    let key = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &scalar,
        &spki[26..],
    )
    .unwrap();
    key.sign(
        &SystemRandom::new(),
        &fields(&[b"solstone/spl/pair/ident/v2", cb, w]),
    )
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
    let sig = signed_identity(fixture, cb, &w);
    let ca = b(fixture, "ca");
    let bundle = if ver == 8 {
        [
            &[2][..],
            &fields(&[b"https://relay.example", b"synthetic.dial.capability"]),
            &2_051_222_400_u64.to_be_bytes(),
        ]
        .concat()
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
    rows.lock().unwrap().insert(id.clone(), keys);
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
            let keys = rows.lock().unwrap().remove(id).unwrap();
            verify_auth(&keys, id, &cb, &auth).unwrap();
            assert_eq!(auth[2], 0);
            send(&mut wire, &verdict(&keys, id, &cb, &auth, 0));
            println!(
                "RECEIPT {}",
                json!({"role":"home","stage":"auth","id":hex::encode(id),"group":group,"cb":hex::encode(h(&cb))})
            );
        }
        other => panic!("unexpected first frame {other}"),
    }
    wire.conn.send_close_notify();
    wire.flush().unwrap();
}
fn device_config(cert: CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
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
    let mut fields_in = &answer[16..];
    let mut read_v = || {
        let length = u16::from_be_bytes(fields_in[..2].try_into().unwrap()) as usize;
        let slice = &fields_in[2..2 + length];
        fields_in = &fields_in[2 + length..];
        slice
    };
    assert_eq!(read_v(), b(fixture, "ca"));
    let sig = read_v();
    let _bundle = read_v();
    assert!(fields_in.is_empty());
    let spki = b(fixture, "spki");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[26..])
        .verify(&fields(&[b"solstone/spl/pair/ident/v2", &cb, &w]), sig)
        .unwrap();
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
}
#[test]
fn live_spl2() {
    let fixture: J = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let f = fixture["fixture"].clone();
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
        4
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
