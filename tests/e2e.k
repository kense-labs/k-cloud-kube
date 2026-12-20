import os;
import std;
import cloud_kube from "..";
import cloud_kube.internal.kube_val;
import cloud_kube.internal.kube_lb_yaml;
import cloud_kube.internal.kube_crypto_tls;
import cloud_kube.internal.kube_crypto_x509;
import cloud_kube.internal.kube_crypto_ecdsa;
import cloud_kube.internal.kube_digest_sha2;
import cloud_kube.internal.kube_storage_checkpoint;
import cloud_kube.internal.kube_http_client;
import cloud_kube.internal.kube_node_semver;
import cloud_kube.internal.kube_join_pem;
import net;
import base64;
import json;
fn main() {
    let av = args();
    if av.len == 3 && starts_with(av[1], "--tls-") {
        kube_tls_mock(av[1], av[2]);
        return;
    }
    if av.len == 3 && av[1] == "--kube-split" {
        kube_split_mock(av[2]);
        return;
    }
    if av.len == 3 && av[1] == "--kube-api" {
        kube_api_mock(av[2]);
        return;
    }
    disk_scan_checks();
    s3_snapshot_checks();
    bootstrap_token_checks();
    dynamiclistener_checks();
    var f = cloud_kube::SnapshotFile { node: "node.lab", file: "Test.db", location: "file:///backup/Test.db", created: 100, size: 5, ready: true, .. };
    assert(cloud_kube::snapshot_name(f) == "local-test.db-054669");
    f.location = "file:///backup/../Test.db"; assert(cloud_kube::snapshot_name(f).len == 0);
    f.location = "s3://my-bucket/d/Test.db"; f.bucket = "my-bucket"; f.prefix = "d";
    assert(cloud_kube::snapshot_name(f) == "s3-test.db-ca752b");
    f.prefix = "other"; assert(cloud_kube::snapshot_name(f).len == 0);
    f = cloud_kube::SnapshotFile { node: "node.lab", file: "bad_name.zip", location: "file:///backup/bad_name.zip", compressed: true, created: 100, size: 5, ready: true, .. };
    assert(cloud_kube::snapshot_name(f) == "local-etcd-snapshot-node-100.zip-dbe019");
    f.message = "failure"; assert(cloud_kube::snapshot_document(f).len == 0);
    assert(cloud_kube::addon_name("/manifests/core.dns.yaml") == "core");
    assert(cloud_kube::addon_name("/manifests/.hidden").len == 0);
    assert(!cloud_kube::addon_kinds("apps/v1, Kind=Deployment;"));
    assert(cloud_kube::addon_map_data("a", "{\"kind\":\"ConfigMap\",\"apiVersion\":\"v1\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"a\"},\"data\":{\"k\":1}}").len == 0);
    resume_queue_checks();
    paging_checks();
    event_checks();
    controller_checks();
    daemon_checks();
    lb_checks();
    cloud_init_checks();
    instance_checks();
    agreement_checks();
    stage_checks();
    metadata_checks();
    version_checks();
    node_checks();
    journal_checks();
    supervisor_checks();
    join_checks();
    agent_checks();
    feed_checks();
    resume_checks();
    var state_tls = cloud_kube::Node { "worker", "test", "uid", "old", .. };
    assert(cloud_kube::pulse_mtls("127.0.0.1", 1, 500, 5000000, 40, 1, "localhost", "", "", "", 0, state_tls) == -7);
    assert(state_tls.uid[..] == "uid" && state_tls.version[..] == "old");
    let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    let data = "{\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"42\"},\"items\":[{\"metadata\":{\"name\":\"pod-1\"}},{\"metadata\":{\"name\":\"pod-2\"}}]}";
    var state = cloud_kube::Snapshot { .. };
    for i in 4 {
        let client = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
        let peer = net::accept(l, 1000); assert(peer > 0); defer net::close(peer);
        let response = str("HTTP/1.1 ", if i == 2 { "403 Denied" } else { "200 OK" }, "\r\nContent-Length: ", data.len, "\r\n\r\n", data);
        if i != 3 { assert(net::write_all(peer, response)); }
        let rc = cloud_kube::list_resources(client, "localhost", "default", "pods", if i == 3 { 20 } else { 1000 }, state);
        var request = str(""); assert(net::read(peer, request, 4096) > 0 && starts_with(request, "GET /api/v1/namespaces/default/pods HTTP/1.1"));
        if i == 3 { assert(cloud_kube::kube_diagnostic(rc) == "timeout"); }
        else if i == 2 { assert(rc == 403); }
        else { assert(rc == 0); }
        assert(state.count == 2 && state.names[1][..] == "pod-2" && state.version[..] == "42");
    }
    var other = cloud_kube::Snapshot { .. };
    assert(cloud_kube::decode(200, data, other) == 0 && other.count == 2);
    assert(cloud_kube::decode(200, "{\"items\":null}", state) < 0 && state.count == 2);
    assert(cloud_kube::decode(200, "{\"metadata\":{\"continue\":\"next\"},\"items\":[]}", state) < 0 && state.count == 2);
    assert(!cloud_kube::segment("../admin") && !cloud_kube::segment("pods?x"));
    var snapshot = str("previous");
    assert(cloud_kube::commit_metrics(200, "up 1\n", 5, snapshot) == 0);
    assert(cloud_kube::commit_metrics(503, "error\n", 80, snapshot) == -5);
    assert(cloud_kube::commit_metrics(200, "up 0\n", 4, snapshot) == -2);
    assert(snapshot[..] == "up 1\n");
    extra_kube_internals();
    extra_kube_api();
    print("E2E OK");
}
fn kube_tls_mock(mode: const u8[:], port_s: const u8[:]) {
    let ED_SEED = "\x02\x9b\xd7\x17\xb7\x5d\x9a\x88\xf7\xa0\x5f\x84\xfd\xd6\xee\xfd\xf7\xbd\x9c\xdd\x44\x9e\xd1\xa6\x1a\x28\x52\x7a\x8f\xc3\x53\x70";
    let ED_PUB = "\x6c\x4f\x70\xf6\x44\xed\xdf\x3d\x81\xfb\xce\xf7\x65\x42\x3a\x51\x3f\x28\x29\x6d\xd5\x86\x7c\x07\xe0\x4e\xb1\xda\xa9\xcc\x54\x96";
    let ED_CERT = "\x30\x81\xec\x30\x81\x9f\xa0\x03\x02\x01\x02\x02\x01\x65\x30\x05\x06\x03\x2b\x65\x70\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x54\x65\x73\x74\x20\x43\x41\x30\x1e\x17\x0d\x32\x35\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x17\x0d\x33\x30\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x30\x14\x31\x12\x30\x10\x06\x03\x55\x04\x03\x0c\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\x6c\x4f\x70\xf6\x44\xed\xdf\x3d\x81\xfb\xce\xf7\x65\x42\x3a\x51\x3f\x28\x29\x6d\xd5\x86\x7c\x07\xe0\x4e\xb1\xda\xa9\xcc\x54\x96\xa3\x18\x30\x16\x30\x14\x06\x03\x55\x1d\x11\x04\x0d\x30\x0b\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00\xfa\x7e\x7a\x36\x25\xf2\x88\x48\xc4\x72\x93\xbf\x23\x6d\x07\x44\x76\x71\x0c\x9d\xd6\xa5\x22\x0a\xc3\xa0\x5d\x5c\x87\x60\x89\x19\xe0\xe1\x0a\x20\x99\x2f\x94\x6c\xf7\x1b\xbb\x4f\xd9\x96\x2c\x18\x75\xef\x0a\xa5\xa7\xb6\xa3\x91\xff\xa3\x92\x08\xe7\xcf\xd8\x0c";
    let CA_DER = "\x30\x82\x01\x8b\x30\x82\x01\x32\xa0\x03\x02\x01\x02\x02\x14\x41\xc3\xb9\xed\xe9\x94\xf0\xe9\x20\xdc\xf0\xd4\xc1\xe0\x69\x01\xb1\xaa\x16\xb5\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x33\x32\x30\x36\x31\x31\x31\x33\x32\x38\x34\x38\x5a\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x1b\x24\x39\xab\x54\x79\x99\x11\x47\x6c\x2d\x44\x84\x5c\xc2\x7c\x23\x9f\x0f\x79\x39\x9b\xae\xe1\x2a\xe9\x22\x35\xc8\x9b\x36\x93\xc7\x40\x0d\xab\x3e\xb2\xfb\x3f\xcf\xbe\x9d\xd6\x9e\x55\x87\xcf\x83\x3b\xab\xec\xed\x63\x1d\xaf\x55\x48\xa8\x04\x92\xe4\xf1\x3d\xa3\x66\x30\x64\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x69\xe7\x1f\x28\x42\x79\x43\x78\x03\x60\x80\x96\x71\x03\xd4\xf2\x29\xb7\x44\x9d\x29\x40\xb1\xc8\xbf\x03\xc8\x55\xc6\x0b\x81\x2b\x02\x20\x6d\x64\x93\xfc\x0d\xdf\x8b\xff\x45\x9f\xac\x36\x88\x11\x28\xc5\x10\x6c\xe1\xb7\xe1\xef\x80\x43\xb2\x0d\xc5\x86\x1a\x63\x3b\x7a";
    let SRV_SEC1 = "\x30\x77\x02\x01\x01\x04\x20\xb8\x94\xdf\x3e\x60\x46\x0f\x7c\x8f\x0b\xe3\x45\x49\x97\xac\xf9\x21\x7d\xd0\x1d\xdb\xad\xc9\xfb\xe9\x06\xb9\x62\x72\xf7\x09\x6a\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55";
    let SRV_DER = "\x30\x82\x01\xc4\x30\x82\x01\x6b\xa0\x03\x02\x01\x02\x02\x14\x70\x98\xaf\xb1\x7a\x9b\xe8\x06\x73\xa5\x15\x9f\x47\x93\x4f\x22\x1c\xb2\x4a\xdd\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x32\x39\x30\x39\x31\x35\x31\x33\x32\x38\x34\x38\x5a\x30\x14\x31\x12\x30\x10\x06\x03\x55\x04\x03\x0c\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55\xa3\x81\x9c\x30\x81\x99\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x1d\x06\x03\x55\x1d\x25\x04\x16\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1a\x06\x03\x55\x1d\x11\x04\x13\x30\x11\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x87\x04\x7f\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x93\x91\x23\x27\xf7\x8d\x46\x79\xbd\xd2\x8e\x19\x10\xe5\x8f\x33\x88\x58\x7a\xf6\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x56\x63\x30\x3f\xa4\x1e\x9c\x7e\x2a\xa8\x6f\x06\x26\x27\x48\x0f\xad\x67\xbb\x6f\x9f\x69\x08\x16\x2a\xfa\xcc\xb6\x4a\x57\xb1\x8e\x02\x20\x0b\x9b\x11\x06\xf3\x6c\xa8\x3a\x4a\xa6\xbf\x57\x95\x74\xfa\x86\x7e\x57\x4b\x02\x2f\xc9\x2c\x82\xa3\xa1\x7a\x87\x53\xcd\xdc\xda";

    let port, ok = parse_int(port_s); assert(ok);
    let l = net::listen_tcp("127.0.0.1", port as i32); assert(l > 0); defer net::close(l);
    write_stderr("READY\n");
    let peer = net::accept(l, 3000); assert(peer > 0); defer net::close(peer);
    assert(net::set_timeout(peer, 2000, 2000));
    var ch_rec = str("");
    while ch_rec.len < 5 { assert(net::read(peer, ch_rec, 5 - ch_rec.len) > 0); }
    let ch_end = 5 + kube_crypto_tls::big(ch_rec, 3, 2);
    while ch_rec.len < ch_end { assert(net::read(peer, ch_rec, ch_end - ch_rec.len) > 0); }
    let ch = ch_rec[5..];
    let cli_pub = ch[ch.len - 32..];
    let bob:  u8[32] = [93, 171, 8, 126, 98, 74, 138, 75, 121, 225, 127, 139, 131, 128, 14, 230, 111, 59, 177, 41, 38, 24, 182, 253, 28, 47, 139, 39, 255, 136, 224, 235];
    let bpub: u8[32] = [222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67, 200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79];
    var shared: u8[32] = [0; 32];
    assert(kube_crypto_tls::x25519(bob, cli_pub, shared));
    let is_ed = mode == "--tls-ed" || mode == "--tls-http";
    var sh = str("\x02\x00\x00\x56\x03\x03");
    for i in 32 { sh.push((32 + i) as u8); }
    sh.append("\x00\x13\x03\x00\x00\x2e");
    if is_ed {
        sh.append("\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x24\x00\x1d\x00\x20"); sh.append(bpub);
    } else {
        sh.append("\x00\x33\x00\x24\x00\x1d\x00\x20"); sh.append(bpub); sh.append("\x00\x2b\x00\x02\x03\x04");
    }
    var sh_rec = str("\x16\x03\x03\x00\x5a"); sh_rec.append(sh);
    assert(kube_crypto_tls::write_all(peer, sh_rec));
    if mode == "--tls-bad" {
        var hello_b = str(ch); hello_b.append(sh);
        let z0: u8[32] = [0; 32];
        let h_b = kube_crypto_tls::auth(kube_crypto_tls::derive(kube_crypto_tls::auth(z0, z0), "derived", kube_crypto_tls::sha256(""), 32), shared);
        let hs_b = kube_crypto_tls::derive(h_b, "s hs traffic", kube_crypto_tls::sha256(hello_b), 32);
        var s_b = kube_crypto_tls::Session { .. }; kube_crypto_tls::install(s_b, hs_b);
        let frag = "\x08\x00\x00\x4001234567890123456789012345678901";
        for k in 32 { var r1 = str(""); assert(kube_crypto_tls::protect(s_b, 22, frag[k..k + 1], r1)); if !kube_crypto_tls::write_all(peer, r1) { break; } }
        return;
    }
    if is_ed { assert(kube_crypto_tls::write_all(peer, "\x14\x03\x03\x00\x01\x01")); }
    var hello = str(ch); hello.append(sh);
    let zeros: u8[32] = [0; 32];
    let early = kube_crypto_tls::auth(zeros, zeros);
    let empty = kube_crypto_tls::sha256("");
    let salt = kube_crypto_tls::derive(early, "derived", empty, 32);
    let hand = kube_crypto_tls::auth(salt, shared);
    let hh = kube_crypto_tls::sha256(hello);
    let hs = kube_crypto_tls::derive(hand, "s hs traffic", hh, 32);
    var srv_hs = kube_crypto_tls::Session { .. }; kube_crypto_tls::install(srv_hs, hs);
    var flight = str("\x08\x00\x00\x02\x00\x00");
    if is_ed {
        flight.append("\x0d\x00\x00\x20\x00\x00\x1d\x00\x0d\x00\x04\x00\x02\x04\x03\x00\x32\x00\x04\x00\x02\x04\x03\x00\x2f\x00\x05\x00\x03\x00\x01x\x00\x05\x00\x00");
    }
    let cert_bytes = if is_ed { ED_CERT } else { SRV_DER };
    var cert_msg = str("");
    kube_crypto_tls::put16(cert_msg, 0x0b00); kube_crypto_tls::put16(cert_msg, cert_bytes.len + 9);
    kube_crypto_tls::put16(cert_msg, 0); kube_crypto_tls::put16(cert_msg, cert_bytes.len + 5);
    cert_msg.push(0); kube_crypto_tls::put16(cert_msg, cert_bytes.len); cert_msg.append(cert_bytes); kube_crypto_tls::put16(cert_msg, 0);
    flight.append(cert_msg);
    var tr = str(hello); tr.append(flight);
    var to_sign = str(""); for i in 64 { to_sign.push(32); }
    to_sign.append("TLS 1.3, server CertificateVerify"); to_sign.push(0); to_sign.append(kube_crypto_tls::sha256(tr));
    var sig = str("");
    if is_ed {
        var esig: u8[64] = [0; 64]; assert(kube_crypto_tls::sign_ed25519(ED_SEED, ED_PUB, to_sign, esig)); sig.append(esig);
    } else {
        assert(kube_crypto_ecdsa::sign_p256(SRV_SEC1[7..39], SRV_SEC1[56..], to_sign, sig));
        if mode == "--tls-p256-bad" { sig[sig.len - 1] ^= 1; }
    }
    var cv = str("");
    kube_crypto_tls::put16(cv, 0x0f00); kube_crypto_tls::put16(cv, sig.len + 4);
    kube_crypto_tls::put16(cv, if is_ed { 0x0807 } else { 0x0403 }); kube_crypto_tls::put16(cv, sig.len); cv.append(sig);
    flight.append(cv); tr.append(cv);
    let fkey = kube_crypto_tls::derive(hs, "finished", "", 32);
    let fin_mac = kube_crypto_tls::auth(fkey, kube_crypto_tls::sha256(tr));
    flight.append("\x14\x00\x00\x20"); flight.append(fin_mac);
    tr.append("\x14\x00\x00\x20"); tr.append(fin_mac);
    let split_at = flight.len / 2;
    var rec1 = str(""); assert(kube_crypto_tls::protect(srv_hs, 22, flight[..split_at], rec1));
    var rec2 = str(""); assert(kube_crypto_tls::protect(srv_hs, 22, flight[split_at..], rec2));
    assert(kube_crypto_tls::write_all(peer, rec1)); assert(kube_crypto_tls::write_all(peer, rec2));
    if mode == "--tls-p256-bad" || mode == "--tls-disc" { return; }
    var cfin = str(""); assert(kube_crypto_tls::receive_record(peer, cfin));
    let full = kube_crypto_tls::sha256(tr);
    let next = kube_crypto_tls::derive(hand, "derived", empty, 32);
    let master = kube_crypto_tls::auth(next, zeros);
    let s_app = kube_crypto_tls::derive(master, "s ap traffic", full, 32);
    var srv_tx = kube_crypto_tls::Session { .. }; kube_crypto_tls::install(srv_tx, s_app);
    if mode == "--tls-http" {
        var creq = str(""); assert(kube_crypto_tls::receive_record(peer, creq));
        var hrec = str(""); assert(kube_crypto_tls::protect(srv_tx, 23, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", hrec));
        assert(kube_crypto_tls::write_all(peer, hrec));
        sleep_ms(30);
        return;
    }
    var app_rec = str(""); assert(kube_crypto_tls::protect(srv_tx, 23, "pong", app_rec));
    assert(kube_crypto_tls::write_all(peer, app_rec));
    var drain = str(""); while kube_crypto_tls::receive_record(peer, drain) {}
}

fn y_ok(text: const u8[:]) {
    var p = kube_val::Pool { .. };
    let id, err = kube_lb_yaml::parse(p, text);
    assert(id >= 0 && err.len == 0);
}

fn y_err(text: const u8[:]) {
    var p = kube_val::Pool { .. };
    let id, err = kube_lb_yaml::parse(p, text);
    assert(id < 0 && err.len > 0);
}

fn extra_kube_internals() {
    let ED_SEED = "\x02\x9b\xd7\x17\xb7\x5d\x9a\x88\xf7\xa0\x5f\x84\xfd\xd6\xee\xfd\xf7\xbd\x9c\xdd\x44\x9e\xd1\xa6\x1a\x28\x52\x7a\x8f\xc3\x53\x70";
    let ED_PUB = "\x6c\x4f\x70\xf6\x44\xed\xdf\x3d\x81\xfb\xce\xf7\x65\x42\x3a\x51\x3f\x28\x29\x6d\xd5\x86\x7c\x07\xe0\x4e\xb1\xda\xa9\xcc\x54\x96";
    let ED_CERT = "\x30\x81\xec\x30\x81\x9f\xa0\x03\x02\x01\x02\x02\x01\x65\x30\x05\x06\x03\x2b\x65\x70\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x54\x65\x73\x74\x20\x43\x41\x30\x1e\x17\x0d\x32\x35\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x17\x0d\x33\x30\x30\x31\x30\x31\x30\x30\x30\x30\x30\x30\x5a\x30\x14\x31\x12\x30\x10\x06\x03\x55\x04\x03\x0c\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00\x6c\x4f\x70\xf6\x44\xed\xdf\x3d\x81\xfb\xce\xf7\x65\x42\x3a\x51\x3f\x28\x29\x6d\xd5\x86\x7c\x07\xe0\x4e\xb1\xda\xa9\xcc\x54\x96\xa3\x18\x30\x16\x30\x14\x06\x03\x55\x1d\x11\x04\x0d\x30\x0b\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x05\x06\x03\x2b\x65\x70\x03\x41\x00\xfa\x7e\x7a\x36\x25\xf2\x88\x48\xc4\x72\x93\xbf\x23\x6d\x07\x44\x76\x71\x0c\x9d\xd6\xa5\x22\x0a\xc3\xa0\x5d\x5c\x87\x60\x89\x19\xe0\xe1\x0a\x20\x99\x2f\x94\x6c\xf7\x1b\xbb\x4f\xd9\x96\x2c\x18\x75\xef\x0a\xa5\xa7\xb6\xa3\x91\xff\xa3\x92\x08\xe7\xcf\xd8\x0c";
    let CA_DER = "\x30\x82\x01\x8b\x30\x82\x01\x32\xa0\x03\x02\x01\x02\x02\x14\x41\xc3\xb9\xed\xe9\x94\xf0\xe9\x20\xdc\xf0\xd4\xc1\xe0\x69\x01\xb1\xaa\x16\xb5\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x33\x32\x30\x36\x31\x31\x31\x33\x32\x38\x34\x38\x5a\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x1b\x24\x39\xab\x54\x79\x99\x11\x47\x6c\x2d\x44\x84\x5c\xc2\x7c\x23\x9f\x0f\x79\x39\x9b\xae\xe1\x2a\xe9\x22\x35\xc8\x9b\x36\x93\xc7\x40\x0d\xab\x3e\xb2\xfb\x3f\xcf\xbe\x9d\xd6\x9e\x55\x87\xcf\x83\x3b\xab\xec\xed\x63\x1d\xaf\x55\x48\xa8\x04\x92\xe4\xf1\x3d\xa3\x66\x30\x64\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x69\xe7\x1f\x28\x42\x79\x43\x78\x03\x60\x80\x96\x71\x03\xd4\xf2\x29\xb7\x44\x9d\x29\x40\xb1\xc8\xbf\x03\xc8\x55\xc6\x0b\x81\x2b\x02\x20\x6d\x64\x93\xfc\x0d\xdf\x8b\xff\x45\x9f\xac\x36\x88\x11\x28\xc5\x10\x6c\xe1\xb7\xe1\xef\x80\x43\xb2\x0d\xc5\x86\x1a\x63\x3b\x7a";
    let SRV_SEC1 = "\x30\x77\x02\x01\x01\x04\x20\xb8\x94\xdf\x3e\x60\x46\x0f\x7c\x8f\x0b\xe3\x45\x49\x97\xac\xf9\x21\x7d\xd0\x1d\xdb\xad\xc9\xfb\xe9\x06\xb9\x62\x72\xf7\x09\x6a\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55";
    let SRV_DER = "\x30\x82\x01\xc4\x30\x82\x01\x6b\xa0\x03\x02\x01\x02\x02\x14\x70\x98\xaf\xb1\x7a\x9b\xe8\x06\x73\xa5\x15\x9f\x47\x93\x4f\x22\x1c\xb2\x4a\xdd\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x32\x39\x30\x39\x31\x35\x31\x33\x32\x38\x34\x38\x5a\x30\x14\x31\x12\x30\x10\x06\x03\x55\x04\x03\x0c\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55\xa3\x81\x9c\x30\x81\x99\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x1d\x06\x03\x55\x1d\x25\x04\x16\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1a\x06\x03\x55\x1d\x11\x04\x13\x30\x11\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x87\x04\x7f\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x93\x91\x23\x27\xf7\x8d\x46\x79\xbd\xd2\x8e\x19\x10\xe5\x8f\x33\x88\x58\x7a\xf6\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x56\x63\x30\x3f\xa4\x1e\x9c\x7e\x2a\xa8\x6f\x06\x26\x27\x48\x0f\xad\x67\xbb\x6f\x9f\x69\x08\x16\x2a\xfa\xcc\xb6\x4a\x57\xb1\x8e\x02\x20\x0b\x9b\x11\x06\xf3\x6c\xa8\x3a\x4a\xa6\xbf\x57\x95\x74\xfa\x86\x7e\x57\x4b\x02\x2f\xc9\x2c\x82\xa3\xa1\x7a\x87\x53\xcd\xdc\xda";

    let example_key = "\x30\x77\x02\x01\x01\x04\x20\xc9\xaf\xa9\xd8\x45\xba\x75\x16\x6b\x5c\x21\x57\x67\xb1\xd6\x93\x4e\x50\xc3\xdb\x36\xe8\x9b\x12\x7b\x8a\x62\x2b\x12\x0f\x67\x21\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99";
    let example_leaf = "\x30\x82\x01\x91\x30\x82\x01\x38\xa0\x03\x02\x01\x02\x02\x14\x1e\x18\x66\xe0\x21\x92\xad\x47\xdf\xe9\x6b\x18\x27\x18\x3d\x97\x14\x2c\x9b\xf7\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x54\x65\x73\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x32\x30\x33\x33\x5a\x17\x0d\x32\x37\x30\x31\x31\x31\x31\x36\x32\x30\x33\x33\x5a\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f\x72\x66\x63\x36\x39\x37\x39\x2d\x66\x69\x78\x74\x75\x72\x65\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99\xa3\x67\x30\x65\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x1a\x95\x69\x57\x9b\xce\x32\x9a\x94\x2d\x07\x69\xc9\xc0\xb5\x64\x31\x56\x37\x10\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x4c\xd8\xf1\x5c\x30\x24\xa4\x59\x3c\x15\x8a\xd2\x1c\xbc\x8e\xd6\xc7\xdb\xc7\x3a\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x72\x7c\x16\xc5\x8a\x8b\x74\x99\x86\x39\x6c\x29\x9c\xca\xe3\xbb\x6e\x28\x20\x64\x5f\xe0\x17\x2a\xb7\xdf\x01\xe9\x68\x81\x6c\x9b\x02\x20\x38\x99\x3c\x6a\x20\x04\x3e\xa4\x4d\xce\xea\xb7\x12\xe3\x85\x52\xa6\x5d\x09\x06\xb1\x38\xbd\x0e\x02\xa2\x7b\xf5\x0f\x43\x74\x04";
    // 1. kube_val + kube_lb_yaml full sweep
    var vp = kube_val::Pool { .. };
    let rich = "{\"a\":null,\"b\":true,\"c\":false,\"d\":-7,\"e\":1.5,\"f\":1.0,\"g\":[],\"h\":[1,2],\"i\":{},\"s\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u0041\\u00e9\\u4e2d\\uD83D\\uDE00\"}";
    let rid, rerr = kube_val::parse_json(vp, rich); assert(rid >= 0 && rerr.len == 0);
    let jbads = ["", "\"", "\"\\", "\"\\x\"", "\"\\u12\"", "\"\\uGGGG\"", "\"\x01\"", "{1}", "{\"a\"1}", "{\"a\":1", "{\"a\":1 2}", "{\"a\":@}", "[1", "[1 2]", "[@]", "-", "@", "1 2"];
    for jb in jbads { let bid, berr = kube_val::parse_json(vp, jb); assert(bid < 0 && berr.len > 0); }
    let did, derr = kube_val::parse_json(vp, "{\"a\":1,\"a\":2}"); assert(did >= 0 && derr.len == 0);
    assert(kube_val::intern(vp, "").len == 0);
    let harr = kube_val::obj_get(vp, rid, "h");
    assert(kube_val::arr_get(vp, harr, 99) == -1 && kube_val::arr_get(vp, -1, 0) == -1);
    assert(kube_val::as_str(vp, rid).len == 0 && kube_val::as_str(vp, -1).len == 0);
    assert(kube_val::clone(vp, -1) == -1);
    let _ = kube_val::new_str_styled(vp, "st", 1);
    kube_val::obj_set_span(vp, rid, kube_val::intern(vp, "a"), kube_val::new_int(vp, 2));
    assert(kube_lb_yaml::location(vp, -1) == 0 && kube_lb_yaml::value(vp, -1).len == 0);
    assert(kube_lb_yaml::lookup(vp, rid, "a") >= 0);

    y_ok("\xef\xbb\xbf# head\r\n--- # start\r\na: 1\r\n...\r\n");
    y_ok("dq: \"\\\"\\\\\\/\\ \\n\\r\\t\\0\\a\\b\\v\\f\\e\\x41\\x4a\\x4F\\u0041\\u00e9\\u4e2d\\U0001F600\\q\"\n");
    y_ok("dq_fb: \"\\xZ\\u12\\uZZZZ\\U1234\\UZZZZZZZZ\"\n");
    y_ok("dq2: \"line1 \\\r\n  line2 \\\n  line3\r\n  folded\n\n  para  \"\n");
    y_ok("sq: 'it''s\r\n  folded\n\n  para' # c\n");
    y_ok("\"dqkey\": 1 # c\n'sqkey': 2\n");
    y_ok("s1: !!str 123\nn1: !!null x\nn2: ~\nn3: null\nn4: Null\nb1: true\nb2: False\n");
    y_ok("h1: +0x1f\nh2: -0x1A\nh3: 0xZZ\no1: +0o17\no2: -0o17\no3: 0o99\n");
    y_ok("i1: +42\ni2: -42\nf1: .inf\nf2: +.inf\nf3: -.inf\nf4: .nan\nf5: +1.5e-2\nf6: 1.2E+3\nf7: 1e\nf8: 1.2x\n");
    y_ok("ml: first line\n  second line\n\n  third line # end\nnext: http://host:80/x\n");
    y_ok("ml2: a\n  b\n---\n");
    y_ok("ml3: a\n  b\n...\n");
    y_ok("l1: | # c\r\n  a\r\n\r\n  b\r\n    ind\r\n\r\n");
    y_ok("l2: |-\n  a\n\n");
    y_ok("l3: |+\n  a\n\n");
    y_ok("l4: |2\n    a\n  b");
    y_ok("f1: >\n  a\n  b\n\n  c\n    d\n    e\n  f\n\n");
    y_ok("f2: >-\n  a\n  b\n\n");
    y_ok("f3: >+\n  a\n\n");
    y_ok("f4: >2\n    a\n  b");
    y_ok("e1: |\n\ne2: |+\n\n\ne3: |-\n\nnext: 1\n");
    y_ok("n: &an ~\nb: &ab true\ni: &ai 7\nf: &af 1.5\ns: &as hi\na: &aa [1, 2]\nm: &am\n  x: 1\n  y: 2\nm2: &am2 !tag\n  y: 9\n  z: 3\ncn: *an # c\ncb: *ab\nci: *ai\ncf: *af\ncs: *as\nca: *aa\ncm: *am\nmg1:\n  x: 10\n  <<: *am\nmg2:\n  <<: [*am, *am2]\n");
    y_ok("a: &dup 1\nb: &dup 2\nc: *dup\n");
    y_ok("a: []\nb: [1, 2, ]\nc: [1, [2, 3], {k: v, \"dq\": 'sq', 'sq2': 1, emp:, bare}]\nd: {} # c\n");
    y_ok("m: &fm {a: 1, b: 2}\nm2: &fm2 {b: 3, c: 4}\nf1: {a: 9, <<: *fm}\nf2: {<<: [*fm, *fm2]}\n");
    y_ok("[a\n  b,\n  c]\n");
    y_ok("[ # c\n  1, # c2\n  2, \"dqval\", &fa !ft foo   , *fa]\n");
    y_ok("[foo # c\n, bar \n  baz, p\n\n  q]\n");
    y_ok("s0: |\n\n  leading_blank\n");
    y_ok("a: \"foo \n  bar\"\n");
    y_ok("s1: |2\n  a\n    \n  b\ns2: >\n  a\n\n    b\n");
    y_ok("mlc: a\n  # comment\nk: 1\n");
    y_ok("a: 1\n- 2\n");
    y_ok("- 1\nk: 2\n");
    y_ok("- - a\n  - b\n- x: 1\n  y: 2\n-\n- \"dq\"\n- 'sq'\n- |\n  blk\n- [1, 2]\n");
    y_ok("k1: # c\n  - 1\n  - 2\nk2:\nk3: v\n");
    let ybads = [
        "", "# only\n", "---\n...\n",
        "a: \"unterm", "a: \"\\",
        "a: 'unterm",
        "a: |x\n  hi\n", "a: |0\n  hi\n",
        "a: & 1\n", "a: *missing\n", "a: &r [*r]\n",
        "m: &m 1\na:\n  <<: *m\n", "a:\n  <<: [1]\n",
        "a: [1", "a: {", "a: {a: 1", "a: {k: \"v\" x}",
        "a: {<<: 1}", "a: {<<: [1]}",
        "\"badkey: 1\n", "'badkey: 1\n",
        "a: [1, *missing]\n", "a: {k: *missing}\n",
        "[& 1]\n", "[\"unterm", "[x: y]\n", "a: &r\n  b: *r\n",
        "a: {a: 1, a: 2}", "a: \"ok\"\na: 2\n",
    ];
    for yb in ybads { y_err(yb); }

    // 2. Small internal helpers: kube_node_semver, kube_join_pem, kube_storage_checkpoint
    var sv = str("");
    assert(kube_node_semver::parse_tolerant("\xe2\x81\x9f\xe2\x80\x801", sv) && sv[..] == "1.0.0");
    assert(kube_node_semver::parse_tolerant("1.2", sv) && sv[..] == "1.2.0");
    var pb_out = str("");
    assert(kube_join_pem::read_blocks("-----BEGIN X-----\nAA==\n", 0, "X", pb_out) == -1);
    var tmp = str(""); assert(temp_dir(tmp));
    let ckdir = str(tmp, "/kck-", clock_ns()); assert(make_dir(ckdir)); defer delete_dir(ckdir);
    var ckst = kube_storage_checkpoint::Cursor { .. }; var ckwire = str("");
    assert(kube_storage_checkpoint::encode_checkpoint(ckst, "data", ckwire) == 0);
    let ckobj = str(ckdir, "/", kube_storage_checkpoint::object_name(ckwire));
    assert(write_file(ckobj, "wrong")); defer delete_file(ckobj);
    assert(kube_storage_checkpoint::commit(ckdir, ckst, "data") == 2);

    // 3. TLS 1.3 + X509 P-256 + ECDSA + SHA-256 + kube_http_client mTLS
    var m60 = str(""); for i in 60 { m60.push(97); }
    assert(kube_crypto_tls::sha256(m60).len == 32 && kube_digest_sha2::sha256(m60).len == 32);
    var ek = kube_crypto_ecdsa::PublicKey { .. };
    assert(kube_crypto_ecdsa::init(ek, SRV_SEC1[56..]) == 0 && kube_crypto_ecdsa::verify_ecdsa(ek, "RS256", "m", "\0") == 2);
    var esig = str("");
    assert(kube_crypto_ecdsa::sign_p256_drbg(SRV_SEC1[7..39], SRV_SEC1[56..], "sample", 1, esig));
    assert(!kube_crypto_ecdsa::sign_p256_drbg(SRV_SEC1[7..39], SRV_SEC1[56..], "sample", 16, esig));
    let leaf = "\x30\x82\x01\xe2\x30\x82\x01\x88\xa0\x03\x02\x01\x02\x02\x14\x18\xd8\x81\x1d\x64\xaa\xce\x76\xb0\x66\x8d\x30\x2e\x88\x7a\x80\x0d\x66\x28\xe9\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x37\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x6c\x65\x61\x66\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82\xa3\x81\xc2\x30\x81\xbf\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa0\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x30\x4a\x06\x03\x55\x1d\x11\x04\x43\x30\x41\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x82\x16\x6b\x75\x62\x65\x72\x6e\x65\x74\x65\x73\x2e\x64\x65\x66\x61\x75\x6c\x74\x2e\x73\x76\x63\x87\x04\x7f\x00\x00\x01\x87\x04\x0a\x2b\x00\x01\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x62\x60\x29\xfa\x14\xd8\xf5\x10\x89\x29\xbe\xed\xd0\xe0\xbb\xef\x73\x33\x2b\x9c\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\x9a\x00\x34\x62\xeb\x2e\xdf\x4c\xc7\x0b\x52\x70\xdb\xab\xb2\xf9\x79\xea\x4d\x39\x92\xae\x85\x0d\xa3\xac\xb8\xcb\x79\xa7\x59\xbc\x02\x20\x25\xea\x41\xf0\xf6\x7c\xad\x6e\x8f\x36\x4f\x71\x28\x52\x7b\x1c\x86\x0f\x35\x0f\x00\x1f\xb9\x82\x51\xd9\xf8\x9c\xe7\x0f\xab\x52";
    let mid = "\x30\x82\x01\x85\x30\x82\x01\x2b\xa0\x03\x02\x01\x02\x02\x14\x4e\x07\x61\x83\x6f\xfe\x4b\x4a\xf8\xbd\xce\x62\x51\x83\xe3\x7c\xea\xc0\x0d\x1e\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x39\x30\x39\x30\x37\x31\x36\x31\x30\x31\x32\x5a\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x55\xd0\x11\xf4\x93\xa2\x00\xd4\x58\x07\x7e\xcf\x01\x54\x81\xde\x1c\x7c\x4b\x0a\x31\xed\xdf\x44\x81\xc7\x3a\x3d\x76\x6e\x34\x0b\x28\x8d\x1c\xe0\xff\x2c\xf4\x8f\x63\xf5\xe5\xc5\xc4\xc9\x26\xcb\xbd\x46\x4e\xbd\xf8\xcd\x45\x56\xa0\xca\x7f\x7f\xb4\xd0\x10\xcd\xa3\x66\x30\x64\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\xc8\x23\x6a\x85\x3e\xb8\xea\x06\x66\x9b\xf7\x2e\xfd\x5a\x4f\xa3\x6d\xe7\x61\x29\x17\xdd\x04\x72\xe3\x1e\x37\x40\xa9\x07\xe3\x1f\x02\x20\x5f\x29\xd8\x5d\x3c\x7f\xc4\xf4\x40\x86\x60\xce\x51\xdb\x50\x40\x82\x68\xfa\xa0\xaa\xb4\xa0\x62\x2b\x2f\xbb\x37\xd4\x4b\x15\x75";
    let root1 = "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x5b\xdb\x6d\x36\xa5\x91\x3b\x54\x14\xa8\x69\xf1\xb1\xe9\x0b\x60\x9d\xef\x03\xaa\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd9\xe2\x4c\xca\xdb\xf7\x7f\xca\xa6\xf8\x3b\xdb\xdf\xbd\xc6\x5d\xd2\x47\x6c\xa8\x73\x2c\x6c\xe8\x55\x48\x1d\x3a\xc0\x93\x9c\x35\x02\x21\x00\xb2\xea\x37\xc5\x86\x47\xaf\xed\x01\x0c\x74\x1d\x2d\xb7\x2e\x52\x25\x57\x6a\xf2\x26\x4a\x6b\xcc\xdc\xcb\xaf\x45\x61\x99\xd6\xae";
    let root0 = "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x60\x73\x20\xe3\xa8\x51\xf0\x2a\x22\x73\xcc\x21\xad\x93\xbd\x65\xde\xbf\x6d\x0e\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd1\xcb\xc2\xba\x97\x8b\xab\x09\xdc\xb7\x90\xc3\x3e\x6d\x1c\x85\x1a\x33\x7e\xdb\x76\x7a\x03\x89\x1d\x52\x11\x47\x6b\x9b\x1e\x71\x02\x21\x00\xbe\x04\x83\xc0\x5e\xd6\x94\x76\x30\xc5\x29\x88\x9a\x5a\xb1\xf9\x2f\x6c\x75\xe9\x5e\x43\x26\x87\xfa\x33\x81\x4e\xeb\x81\xe9\x7c";
    let direct = "\x30\x82\x01\xe3\x30\x82\x01\x89\xa0\x03\x02\x01\x02\x02\x14\x39\x17\x89\xf8\x53\x4c\x57\xfe\x42\x78\x00\xeb\xeb\x60\xae\x61\x36\xbc\x73\xcc\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x37\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x6c\x65\x61\x66\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82\xa3\x81\xc2\x30\x81\xbf\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa0\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x30\x4a\x06\x03\x55\x1d\x11\x04\x43\x30\x41\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x82\x16\x6b\x75\x62\x65\x72\x6e\x65\x74\x65\x73\x2e\x64\x65\x66\x61\x75\x6c\x74\x2e\x73\x76\x63\x87\x04\x7f\x00\x00\x01\x87\x04\x0a\x2b\x00\x01\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x62\x60\x29\xfa\x14\xd8\xf5\x10\x89\x29\xbe\xed\xd0\xe0\xbb\xef\x73\x33\x2b\x9c\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\xab\xb6\x74\x4c\xc2\xec\xb7\x95\x6d\x0a\x9d\x78\xf5\xcb\xce\x9b\x9f\x37\xfc\x5a\x18\x51\x0f\x03\x4a\x32\xbe\x0a\x95\x29\x99\x5e\x02\x20\x0e\xef\x63\xc6\x3c\xb8\x20\x20\xdc\x03\xb7\x7a\x49\x03\x60\x66\x89\x03\x80\x35\x4c\x26\x6d\x12\xf9\x22\x42\x60\x7e\x56\xb7\xce";
    let client = "\x30\x82\x01\xe2\x30\x82\x01\x88\xa0\x03\x02\x01\x02\x02\x14\x0f\x1d\x4b\xc0\xd6\x9e\x90\x75\x7b\x55\x48\x09\xca\x95\x80\xb2\x92\x3d\x65\xc8\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x37\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x6c\x65\x61\x66\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82\xa3\x81\xc2\x30\x81\xbf\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa0\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x4a\x06\x03\x55\x1d\x11\x04\x43\x30\x41\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x82\x16\x6b\x75\x62\x65\x72\x6e\x65\x74\x65\x73\x2e\x64\x65\x66\x61\x75\x6c\x74\x2e\x73\x76\x63\x87\x04\x7f\x00\x00\x01\x87\x04\x0a\x2b\x00\x01\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x62\x60\x29\xfa\x14\xd8\xf5\x10\x89\x29\xbe\xed\xd0\xe0\xbb\xef\x73\x33\x2b\x9c\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\xf2\x4e\xfe\x60\x7b\x17\x53\x0e\xcd\xd1\x29\x13\x22\x87\xb1\x81\x59\x88\x65\x2e\x6e\x59\x53\x2f\x01\x5e\xa8\x82\xf4\x23\x1f\x27\x02\x20\x6e\xa3\x80\x59\x61\x9a\x76\x09\xf0\xa4\xc4\x69\xc8\x1b\x0e\x99\x7a\x6c\x45\x1c\xab\xe7\xc1\x43\x0a\xc7\x5d\xa2\x9b\x31\xa3\xf6";
    let wrongusage = "\x30\x82\x01\xe1\x30\x82\x01\x88\xa0\x03\x02\x01\x02\x02\x14\x66\x50\x20\x20\x50\x7f\x70\x52\x57\x23\x0b\x4c\xb8\x19\xf2\x54\x19\x30\xe4\xc5\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x37\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x6c\x65\x61\x66\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82\xa3\x81\xc2\x30\x81\xbf\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\x20\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x30\x4a\x06\x03\x55\x1d\x11\x04\x43\x30\x41\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x82\x16\x6b\x75\x62\x65\x72\x6e\x65\x74\x65\x73\x2e\x64\x65\x66\x61\x75\x6c\x74\x2e\x73\x76\x63\x87\x04\x7f\x00\x00\x01\x87\x04\x0a\x2b\x00\x01\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x62\x60\x29\xfa\x14\xd8\xf5\x10\x89\x29\xbe\xed\xd0\xe0\xbb\xef\x73\x33\x2b\x9c\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x6a\x4d\xb1\xd1\xc6\x6f\x66\xdf\x6e\xdb\xe3\x82\x86\xc8\x22\xa4\xf6\xa5\xde\xb6\x15\x9d\xa2\x97\xec\x7c\x11\x64\xb8\xe3\xf0\x6a\x02\x20\x60\x6e\xfc\x53\xb7\xd0\x01\xe7\x82\x7a\xe2\x7e\xf3\xb4\xe2\x16\xb8\x1d\x9c\xb6\x7f\x66\x49\x03\xda\x55\x52\xa3\xe1\x11\x1b\x22";
    let point = "\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82";
    var xkey: u8[65] = [0; 65];
    for host in ["localhost", "kubernetes.default.svc", "127.0.0.1", "10.43.0.1"] {
        assert(kube_crypto_x509::validate_p256(leaf, mid, root1, host, 20270101000000, xkey) && xkey[..] == point);
        assert(kube_crypto_x509::validate_p256(direct, "", root0, host, 20270101000000, xkey));
    }
    assert(!kube_crypto_x509::validate_p256(client, mid, root1, "localhost", 20270101000000, xkey));
    assert(!kube_crypto_x509::validate_p256(wrongusage, mid, root1, "localhost", 20270101000000, xkey));
    assert(!kube_crypto_x509::validate_p256(leaf, mid, root0, "localhost", 20270101000000, xkey));
    assert(!kube_crypto_x509::validate_p256(leaf, mid, root1, "localhost", 20270229000000, xkey));
    for i in leaf.len { assert(!kube_crypto_x509::validate_p256(leaf[..i], mid, root1, "localhost", 20270101000000, xkey)); }
    var gt_sp = kube_crypto_x509::Span { 0, 0, 17 };
    assert(kube_crypto_x509::cert_time("\x18\x0f20550101000000Z", gt_sp) == 20550101000000);
    var entries = str("");
    entries.push(0); kube_crypto_tls::put16(entries, leaf.len); entries.append(leaf); kube_crypto_tls::put16(entries, 0);
    entries.push(0); kube_crypto_tls::put16(entries, mid.len); entries.append(mid); kube_crypto_tls::put16(entries, 0);
    entries.push(0); kube_crypto_tls::put16(entries, root1.len); entries.append(root1); kube_crypto_tls::put16(entries, 0);
    assert(kube_crypto_tls::server_path(entries, root1, "localhost", 20270101000000, 0x0403, xkey));
    assert(!kube_crypto_tls::server_path(entries, root1, "localhost", 20270101000000, 0x0999, xkey));
    var tr_ed = str("sf"); var pr_ed = str("");
    assert(kube_crypto_tls::client_proof(ED_CERT, ED_SEED, tr_ed, pr_ed));
    assert(!kube_crypto_tls::client_proof(example_leaf, ED_SEED, tr_ed, pr_ed));
    assert(!kube_crypto_tls::requests_scheme("", 0x0101));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x0b\x00\x00\x09\x00\x0d\x00\x04\x00\x02\x08\x07", 0x0403));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x0b\x00\x00\x09\x00\x63\x00\x04\x00\x02\x08\x07", 0x0807));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x13\x00\x00\x11\x00\x0d\x00\x04\x00\x02\x08\x07\x00\x0d\x00\x04\x00\x02\x08\x07", 0x0807));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x10\x00\x00\x0e\x00\x0d\x00\x04\x00\x02\x08\x07\x00\x05\x00\x01x", 0x0807));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x12\x00\x00\x10\x00\x0d\x00\x04\x00\x02\x08\x07\x00\x2f\x00\x03\x00\x01x", 0x0807));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x14\x00\x00\x12\x00\x0d\x00\x04\x00\x02\x08\x07\x00\x2f\x00\x05\x00\x03\x00\x00x", 0x0807));
    assert(!kube_crypto_tls::requests_scheme("\x0d\x00\x00\x0d\x00\x00\x0b\x00\x0d\x00\x04\x00\x02\x08\x07\x00\x05", 0x0807));

    for mode in ["--tls-ed", "--tls-p256", "--tls-p256-bad", "--tls-bad", "--tls-http", "--tls-disc"] {
        let probe = net::listen_tcp("127.0.0.1", 0); assert(probe > 0); let bport = net::local_port(probe); net::close(probe);
        let ch = proc_spawn_ex(str("k\0run\0tests/e2e.k\0--\0", mode, "\0", bport, "\0\0"), "", "", true, "", false, true); assert(ch > 0);
        var rdy = str("");
        for tk in 200 { if (proc_poll(ch, 20) & 2) != 0 { let rn = proc_read_err(ch, rdy, 64); if rn > 0 && find(rdy, "READY") >= 0 { break; } } }
        let fd = net::connect_tcp("127.0.0.1", bport, 2000); assert(fd > 0);
        assert(net::set_timeout(fd, 2000, 2000));
        var chan = kube_crypto_tls::Channel { .. };
        if mode == "--tls-ed" {
            assert(kube_crypto_tls::mutual(fd, "localhost", ED_PUB, 20270101000000, example_leaf, example_key, chan));
            var got = str(""); assert(kube_crypto_tls::receive(fd, chan, got) && got[..] == "pong");
            assert(kube_crypto_tls::send(fd, chan, "ping"));
            assert(kube_crypto_tls::shutdown(fd, chan));
        } else if mode == "--tls-p256" {
            assert(kube_crypto_tls::handshake(fd, "localhost", CA_DER, 20270101000000, chan));
            var got = str(""); assert(kube_crypto_tls::receive(fd, chan, got) && got[..] == "pong");
            assert(kube_crypto_tls::shutdown(fd, chan));
        } else if mode == "--tls-http" {
            var hbody = str("");
            assert(kube_http_client::exchange(fd, "localhost", "GET", "/", "", "", 1024, 2000, hbody, true, ED_PUB, example_leaf, example_key, 20270101000000) == 200 && hbody[..] == "ok");
        } else if mode == "--tls-disc" {
            var dchain = str("");
            assert(kube_crypto_tls::negotiate_impl(fd, "localhost", "", 20270101000000, "", "", chan, true, dchain) && dchain.len > 0);
        } else {
            let tr_bad = if mode == "--tls-p256-bad" { CA_DER } else { ED_PUB };
            assert(!kube_crypto_tls::handshake(fd, "localhost", tr_bad, 20270101000000, chan));
        }
        if mode != "--tls-http" { net::close(fd); }
        proc_wait(ch); proc_close(ch);
    }
}

fn node_checks() {
    assert(cloud_kube::timestamp(951782400000001, true)[..] == "2000-02-29T00:00:00.000001Z");
    assert(cloud_kube::micros("2000-02-29T08:00:00.000001+08:00") == 951782400000001);
    assert(cloud_kube::micros("2100-02-29T00:00:00Z") < 0 && cloud_kube::micros("2026-02-28T00:00:00.0000001Z") < 0);
    assert(!cloud_kube::node_name("Node") && !cloud_kube::node_name("x..y") && !cloud_kube::node_name("x.-bad") && cloud_kube::node_name("x-1.local"));
    let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    let doc = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"x\",\"uid\":\"u\",\"resourceVersion\":\"v\",\"annotations\":{\"kense.io/machine-id\":\"m\"}}}";
    var n = cloud_kube::Node { "x", "m", .. };
    for i in 7 {
        let fd = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
        let peer = net::accept(l, 1000); assert(fd > 0 && peer > 0); defer net::close(peer);
        var wire = str("HTTP/1.1 ", if i == 0 { "201 Created" } else { "200 OK" }, "\r\nTransfer-Encoding: chunked\r\n");
        if i == 2 { wire.append("Content-Length: 1\r\n"); }
        wire.append("\r\n");
        if i == 3 { wire.append("z\r\n"); }
        if i == 4 { wire.append("100001\r\n"); }
        for j in doc.len { wire.append("1\r\n"); wire.push(doc[j]); wire.append("\r\n"); }
        wire.append(if i == 5 { "0\r\nx\n" } else { "0\r\n\r\n" });
        if i == 6 { wire.push(1); }
        assert(net::write_all(peer, wire));
        let rc = cloud_kube::node_rpc(fd, "localhost", if i == 0 { "register" } else { "read-node" }, 0, 0, 1000, n);
        assert((rc == 0) == (i <= 1) && n.uid[..] == "u" && n.version[..] == "v");
        var request = str(""); assert(net::read(peer, request, 4096) > 0);
        if i == 0 { assert(starts_with(request, "POST /api/v1/nodes HTTP/1.1") && find(request, "\"kense.io/machine-id\":\"m\"") > 0); }
        else { assert(starts_with(request, "GET /api/v1/nodes/x HTTP/1.1")); }
    }
    n.lease = "lease"; n.revision = "old"; n.renewed = 1000000;
    let fd = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let peer = net::accept(l, 1000); assert(peer > 0); defer net::close(peer);
    assert(net::write_all(peer, "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n"));
    assert(cloud_kube::node_rpc(fd, "localhost", "renew", 2000001, 40, 1000, n) == 409 && n.renewed == 1000000 && n.revision[..] == "old");
    var request = str(""); assert(net::read(peer, request, 4096) > 0);
    assert(starts_with(request, "PATCH /apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/x HTTP/1.1"));
    assert(find(request, "\"resourceVersion\":\"old\"") > 0 && find(request, "\"renewTime\":\"1970-01-01T00:00:02.000001Z\"") > 0);
    print("Node registration, chunked replies and lease conflict OK");
}

fn journal_checks() {
    let root = str("rotation-", random_seed());
    assert(make_dir(root));
    var n = cloud_kube::Node { "worker", "test", "id", "version", .. };
    n.lease = "lease"; n.revision = "rv"; n.renewed = 100; n.duration = 40;
    let key: u8[32] = [7; 32];
    let active = cloud_kube::NodeIdentity { "initial", key, 1 };
    var j = cloud_kube::NodeJournal { .. };
    assert(cloud_kube::start_journal(root, active, n, j) == 0);
    var stale = j;
    var fresh: u8[1500] = [10; 1500];
    fresh[3] = 0;
    assert(cloud_kube::prepare_renewal(root, fresh, 100, 40, j) == -8);
    assert(j.cursor.revision == 1 && cloud_kube::prepare_renewal(root, fresh, 2000000, 40, j) == 0);
    assert(cloud_kube::prepare_renewal(root, fresh, 3000000, 40, stale) == -9 && stale.pending.len == 0);
    assert(cloud_kube::reopen_journal(root, "worker", "other", 1, stale) == -8);
    assert(cloud_kube::reopen_journal(root, "worker", "test", 2, stale) == -8 && stale.cursor.revision == 1);
    assert(cloud_kube::reopen_journal(root, "worker", "test", 1, stale) == 0 && stale.pending[..] == fresh[..]);
    let bytes = cloud_kube::journal_bytes(j);
    for i in bytes.len { assert(!cloud_kube::parse_journal(bytes[..i], stale)); }
    assert(!cloud_kube::parse_journal(str(bytes, "x"), stale) && stale.cursor.revision == 2);
    assert(delete_file(str(root, "/commit-2")));
    assert(cloud_kube::reopen_journal(root, "worker", "test", 1, stale) == -8 && stale.pending[..] == fresh[..]);
    var names = str("");
    assert(list_dir(root, names));
    for name in split(names, 10) { if name.len > 0 { assert(delete_file(str(root, "/", name))); } }
    assert(delete_dir(root));
}

fn supervisor_checks() {
    let csr = "\x30\x81\xba\x30\x62\x02\x01\x00\x30\x00\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x3f\x40\x44\xd7\x8f\x34\x64\x92\x47\x4a\xb1\xcf\x5f\x0a\x1f\x65\x41\x53\x54\xac\xb8\x76\xdc\xfa\x42\x0f\xba\x14\xf6\x29\xa1\xde\xe2\xb3\x65\x25\x18\xb7\xa5\xf2\x15\x53\x47\x77\xbd\x24\xd7\x87\xf6\x41\xc1\x9d\x4e\x91\xdc\xaa\xeb\xcb\x27\x90\xdf\xb3\x3b\xc2\xa0\x00\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\x8d\x2c\xf0\xfb\xb4\xf5\x25\xbf\x2b\xb3\xb9\xe1\xef\x21\xca\x37\xc1\x25\xe4\x3d\x2f\x9c\x33\x87\x8a\x9f\x84\x9f\x12\x5e\x0f\xd5\x02\x20\x42\x21\x41\xbd\x83\x6a\x35\x84\xea\x7a\xa4\xd2\xe5\x07\xa5\xac\x26\x71\x1d\xb2\xa7\x5e\x9f\x8f\x5b\xd0\x8a\xfe\x01\xe6\xae\x12";
    assert(cloud_kube::supervisor_csr(csr));
    for i in csr.len {
        assert(!cloud_kube::supervisor_csr(csr[..i]));
        var damaged = str(csr);
        damaged[i] ^= 1;
        assert(!cloud_kube::supervisor_csr(damaged));
    }
    let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    let secret = "0123456789abcdef0123456789abcdef";
    for i in 3 {
        let fd = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
        let peer = net::accept(l, 1000); assert(peer > 0 && fd > 0); defer net::close(peer);
        let trust: u8[32] = [0; 32];
        var out = str("");
        if i == 2 { assert(net::write_all(peer, "HTTP/1.1 200 OK\r\n\r\n")); }
        let rc = cloud_kube::supervisor_post(fd, "localhost", 6443, 500, trust, 20261201000000, "worker-a", "192.0.2.1", secret, "basic", if i == 0 { "invalid\r\n" } else { "fixture" }, "", "", if i == 1 { csr[..100] } else { csr }, out);
        assert(out.len == 0 && rc == (if i == 2 { -7 } else { -1 }));
        var sent = str("");
        net::read(peer, sent, 4096);
        assert(find(sent, "fixture") < 0 && find(sent, "bm9kZTpmaXh0dXJl") < 0 && find(sent, secret) < 0 && find(sent, "POST ") < 0);
    }
}

fn join_checks() {
    let pem = "-----BEGIN CERTIFICATE-----\nMIIBZjCCAQugAwIBAgIUW9ttNqWRO1QUqGnxsekLYJ3vA6owCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEcm9vdDAeFw0yNjEyMTIxNjEwMTJaFw0zNjEyMDkxNjEwMTJaMA8xDTALBgNVBAMMBHJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATfJa4rzXcJCC05tErLLm2XZnszNdR+/VC+BnpRZ/1jvLWr5L4gwCEqbrZPOuK+aS9anQ0Xg44ncUL8D6GFXPPso0UwQzASBgNVHRMBAf8ECDAGAQH/AgEBMA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUDoPQY72WwPn4JpMM9yCFP8eJNBUwCgYIKoZIzj0EAwIDSQAwRgIhANniTMrb93/Kpvg729+9xl3SR2yocyxs6FVIHTrAk5w1AiEAsuo3xYZHr+0BDHQdLbcuUiVXavImSmvM3MuvRWGZ1q4=\n-----END CERTIFICATE-----\n";
    let pin = "ba405177acfedc0553b56fa6c019a16ce59567c9859200a87266273b2f10606a";
    let join = str("K10", pin, "::node:fixture");
    for i in 75 { assert(cloud_kube::join_offset(join[..i]) < 0); }
    for i in 64 {
        var changed = str(pin);
        changed[i] = if pin[i] == 48 { 49 } else { 48 };
        var out = str("");
        assert(!cloud_kube::pinned_ca(pem, changed, 20270101000000, out) && out.len == 0);
    }
    let l = net::listen_tcp("127.0.0.1", 0); assert(l > 0); defer net::close(l);
    let fd = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let peer = net::accept(l, 1000); assert(fd > 0 && peer > 0); defer net::close(peer);
    assert(net::write_all(peer, "HTTP/1.1 200 OK\r\n\r\n"));
    var anchor = str("");
    assert(cloud_kube::bootstrap_ca(fd, "localhost", 6443, 500, pin, 20270101000000, anchor) == -7 && anchor.len == 0);
    var sent = str("");
    net::read(peer, sent, 4096);
    assert(find(sent, "GET ") < 0 && find(sent, pin) < 0);
}

fn agent_checks() {
    let prefix = "{\"HTTPSPort\":6443,\"SupervisorPort\":6444,\"ClusterDNS\":\"fd00::a\",\"ClusterDomain\":\"cluster.local\",\"ClusterIPRange\":{\"IP\":\"fd01::\",\"Mask\":\"//////////8AAAAAAAAAAA==\"}";
    var out = cloud_kube::AgentControl { .. };
    var good = str(prefix, ",\"DisableNPC\":true}");
    assert(cloud_kube::agent_control(good, out) && out.pods[..] == "fd01::/64" && out.dns[..] == "fd00::a" && cloud_kube::api_port(out, 1234) == 6443);
    for tail in ["}", ",\"DisableNPC\":true,\"HTTPSPort\":65535}", ",\"DisableNPC\":true,\"ClusterIPRanges\":[{\"IP\":\"fd02::\",\"Mask\":\"//////////8AAAAAAAAAAA==\"}]}", ",\"DisableNPC\":true,\"ClusterDNSs\":[]}", ",\"DisableNPC\":true,\"ServiceIPRange\":{\"IP\":\"10.43.0.1\",\"Mask\":\"//8AAA==\"}}", ",\"DisableNPC\":true,\"ServiceIPRange\":{\"IP\":\"10.43.0.0\",\"Mask\":\"notbase64\"}}", ",\"DisableNPC\":true,\"ClusterDNSs\":[\"fd00::a\",\"10.43.0.10\",\"::1\"]}"] {
        var body = str(prefix, tail);
        assert(!cloud_kube::agent_control(body, out) && out.https == 6443 && out.pods[..] == "fd01::/64");
    }
    for i in good.len { assert(!cloud_kube::agent_control(good[..i], out)); }
    assert(cloud_kube::api_port(out, 0) == 0);
    var result = str("");
    assert(cloud_kube::agent_get("127.0.0.1", "localhost", 6443, 500, 20270101000000, "", "basic", "fixture", "other", result) == -1 && result.len == 0);
}

fn feed_checks() {
    assert(cloud_kube::node_query("a&b=c+%/", 30) == "/api/v1/nodes?watch=true&allowWatchBookmarks=true&timeoutSeconds=30&resourceVersion=a%26b%3Dc%2B%25%2F");
    let listener = net::listen_tcp("127.0.0.1", 0); assert(listener > 0); defer net::close(listener);
    for i in 3 {
        let fd = net::connect_tcp("127.0.0.1", net::local_port(listener), 500);
        let peer = net::accept(listener, 500); assert(fd > 0 && peer > 0); defer net::close(peer);
        assert(net::set_timeout(peer, 500, 500));
        var body = str(if i == 0 { "prior" } else { "" });
        let creds = cloud_kube::NodeIdentity { .. };
        let rc = cloud_kube::node_feed(fd, "localhost", 1500, "", 20270101000000, creds, if i == 1 { "bad\n" } else { "opaque" }, 1, body);
        assert(rc == (if i == 2 { -7 } else { -1 }) && body[..] == (if i == 0 { "prior" } else { "" }));
        var wire = str(""); assert(net::read(peer, wire, 1024) == 0 && wire.len == 0);
    }
}

fn resume_checks() {
    var state = cloud_kube::NodeFeed { .. };
    assert(cloud_kube::begin_feed(-1, state) == 0);
    assert(cloud_kube::begin_feed(0, state) == 1 && state.relist);
    assert(cloud_kube::begin_feed(1, state) == 0);
    assert(cloud_kube::finish_feed(1, 1, 200, "a+b", state) == 0);
    var now = 2;
    for delay in [100, 200, 400, 800, 1600, 3200, 6400, 6400] {
        let ticket = cloud_kube::begin_feed(now, state);
        assert(ticket > 1 && !state.relist && state.cursor[..] == "a+b");
        assert(cloud_kube::finish_feed(ticket - 1, now, 200, "stale", state) == 4 && state.pending);
        assert(cloud_kube::finish_feed(ticket, now - 1, 200, "bad", state) == 4 && state.pending);
        assert(cloud_kube::finish_feed(ticket, now, 503, "bad", state) == 4 && state.pending);
        assert(cloud_kube::finish_feed(ticket, now, 503, "", state) == 1);
        now += delay;
        assert(state.ready_ms == now && cloud_kube::begin_feed(now - 1, state) == 0);
    }
    let next = cloud_kube::begin_feed(now, state);
    assert(cloud_kube::finish_feed(next, now, 410, "", state) == 2 && state.relist && state.cursor[..] == "a+b");
    let fresh = cloud_kube::begin_feed(now + 6400, state);
    assert(cloud_kube::finish_feed(fresh, now + 6400, 200, "after", state) == 0 && !state.relist && state.failures == 0);
    let end = cloud_kube::begin_feed(now + 6401, state);
    assert(cloud_kube::finish_feed(end, now + 6401, 403, "", state) == 3 && state.stopped);
    assert(cloud_kube::begin_feed(now + 7000, state) == 0 && state.cursor[..] == "after");
    var final = cloud_kube::NodeFeed { .. };
    let last = cloud_kube::begin_feed(9223372036854775807, final);
    assert(cloud_kube::finish_feed(last, 9223372036854775807, -1, "", final) == 3 && final.stopped);
}
fn version_checks() {
    var report = cloud_kube::VersionReport { .. };
    let prefix = "{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"7\"},\"items\":[";
    let node = "{\"metadata\":{\"name\":\"cp\",\"labels\":{\"node-role.kubernetes.io/control-plane\":\"true\"}},\"status\":{\"nodeInfo\":{\"kubeletVersion\":\"";
    assert(cloud_kube::control_versions(str(prefix, node, "v1.27.0\"}}}]}"), report) == -1);
    assert(cloud_kube::control_versions(str(prefix, "{}]}"), report) == -4);
    assert(report.failed[..] == "cp" && report.checked == 1 && report.revision[..] == "7");
    assert(cloud_kube::control_versions(str(prefix, node, "v1.28.0+k3s1\"}}}]}"), report) == 0 && report.failed.len == 0);
    assert(cloud_kube::control_versions(str(prefix, "]}"), report) == 0 && report.checked == 0);
}

fn metadata_checks() {
    let bare = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"cp\",\"uid\":\"id\",\"resourceVersion\":\"42\"}}";
    let edits = [
        cloud_kube::MetadataEdit { false, "k3s.io/a", "one\n\"two\"", false },
        cloud_kube::MetadataEdit { false, "k3s.io/b", "中文", false },
        cloud_kube::MetadataEdit { true, "k3s.io/a", "", false },
        cloud_kube::MetadataEdit { true, "gone", "", true },
    ];
    var patch = str(""); var uid = str("");
    assert(cloud_kube::metadata_patch("cp", bare, edits, patch, uid) == 0 && uid[..] == "id");
    let guards = "[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"id\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"42\"}";
    let maps = ",{\"op\":\"add\",\"path\":\"/metadata/annotations\",\"value\":{}},{\"op\":\"add\",\"path\":\"/metadata/annotations/k3s.io~1a\",\"value\":\"one\\n\\\"two\\\"\"},{\"op\":\"add\",\"path\":\"/metadata/annotations/k3s.io~1b\",\"value\":\"中文\"}";
    let labels = ",{\"op\":\"add\",\"path\":\"/metadata/labels\",\"value\":{}},{\"op\":\"add\",\"path\":\"/metadata/labels/k3s.io~1a\",\"value\":\"\"}]";
    let expected = str(guards, maps, labels);
    assert(patch[..] == expected[..]);
    let repeated = [edits[0], edits[0]];
    assert(cloud_kube::metadata_patch("cp", bare, repeated, patch, uid) == -1);
    assert(cloud_kube::metadata_patch("worker", bare, edits, patch, uid) == -4);
    let broken = [cloud_kube::MetadataEdit { false, "k3s.io/a", "\xff", false }];
    assert(cloud_kube::metadata_patch("cp", bare, broken, patch, uid) == -1);
    var large = str(""); for i in 16384 { large.push(97); }
    let oversized = [cloud_kube::MetadataEdit { false, "k3s.io/a", large[..], false }];
    assert(cloud_kube::metadata_patch("cp", bare, oversized, patch, uid) == -2);
    assert(patch[..] == expected[..] && uid[..] == "id");
    let bad = [",\"deletionTimestamp\":\"now\"", ",\"namespace\":\"other\"", ",\"uid\":\"other\"", ",\"labels\":{\"a\":5}", ",\"annotations\":{\"a\":\"0\",\"a\":\"1\"}"];
    for more in bad {
        let invalid = str(bare[..bare.len - 2], more, "}}");
        assert(cloud_kube::metadata_patch("cp", invalid, edits, patch, uid) == -4);
        assert(patch[..] == expected[..] && uid[..] == "id");
    }
    var result = str("before");
    assert(cloud_kube::accept_metadata("cp", "id", edits, 200, bare, result) == -4 && result[..] == "before");
    let changed = str(bare[..bare.len - 2], ",\"labels\":{\"k3s.io/a\":\"\"},\"annotations\":{\"k3s.io/a\":\"one\\n\\\"two\\\"\",\"k3s.io/b\":\"中文\"}}}");
    assert(cloud_kube::accept_metadata("cp", "id", edits, 200, changed, result) == 0 && result[..] == changed[..]);
    assert(cloud_kube::accept_metadata("cp", "other", edits, 200, changed, result) == -4 && result[..] == changed[..]);
}

fn stage_checks() {
    let root = str("stage-", random_seed());
    assert(make_dir(root));
    let path = str(root, "/encryption-config.json");
    let state = str(root, "/encryption-state.json");
    var restored = str("unchanged");
    assert(cloud_kube::restore_stage(root, restored) == -8);
    assert(write_file(path, "abc"));
    var record = str("");
    assert(cloud_kube::stage_from_disk(root, "start", record) == 0);
    assert(record[..] == "start-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert(cloud_kube::save_stage(root, record) == 0 && stat_mode(state, false) == 384);
    assert(cloud_kube::restore_stage(root, restored) == 0 && restored[..] == record[..]);
    assert(write_file_atomic(path, "abc\n"));
    assert(cloud_kube::restore_stage(root, restored) == -9 && restored[..] == record[..]);
    assert(cloud_kube::save_stage(root, record) == -9);
    var previous = str(""); assert(read_file(state, previous) && previous[..] == record[..]);
    assert(cloud_kube::stage_from_disk(root, "rotate", record) == 0);
    assert(record[..] == "rotate-edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb");
    assert(cloud_kube::save_stage(root, record) == 0);
    assert(chmod(state, 420) && cloud_kube::restore_stage(root, restored) == -8);
    assert(chmod(state, 384) && cloud_kube::restore_stage(root, restored) == 0 && restored[..] == record[..]);
    assert(write_file(state, str(record, "\n")) && cloud_kube::restore_stage(root, restored) == -8 && restored[..] == record[..]);
    assert(delete_file(state) && symlink("encryption-config.json", state));
    assert(cloud_kube::save_stage(root, record) == -8 && cloud_kube::restore_stage(root, restored) == -8);
    assert(delete_file(state) && delete_file(path));
    assert(symlink("missing", path) && cloud_kube::stage_from_disk(root, "rotate", restored) == -8 && restored[..] == record[..]);
    assert(delete_file(path));
    var data = str(""); for i in 1048577 { data.push(65); }
    assert(write_file(path, data) && cloud_kube::stage_from_disk(root, "rotate", restored) == -8);
    assert(delete_file(path) && delete_dir(root));
}

fn agreement_checks() {
    let record = "start-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let prefix = "{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"1\"},\"items\":[";
    let member = "{\"metadata\":{\"name\":\"cp\",\"labels\":{\"node-role.kubernetes.io/control-plane\":\"true\"},\"annotations\":{\"k3s.io/encryption-config-hash\":\"";
    let node = str(member, record, "\"}}}");
    assert(cloud_kube::stage_agreement(str(prefix, node, "]}"), "cp", record) == 0);
    assert(cloud_kube::stage_agreement(str(prefix, node, ",", node, "]}"), "cp", record) == -4);
    assert(cloud_kube::stage_agreement(str(prefix, node, "]}"), "absent", record) == -10);
    assert(cloud_kube::stage_agreement(str(prefix, member, "prepare\"}}}]}"), "cp", record) == -4);
    assert(cloud_kube::stage_agreement(str(prefix, "]}"), "cp", record) == -10);
    assert(cloud_kube::stage_agreement(str(prefix, "{\"metadata\":{\"name\":\"worker\"}}]}"), "cp", record) == -4);
    assert(cloud_kube::stage_agreement(str(prefix, node, "]}"), "cp", "") == -1);
}

fn instance_checks() {
    assert(cloud_kube::instance_exists() && !cloud_kube::instance_shutdown());
    let head = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"test-node\",\"uid\":\"id\",\"resourceVersion\":\"7\"";
    let v4 = "\"k3s.io/internal-ip\":\"10.0.0.1\"";
    let ext = "\"k3s.io/external-ip\":\"1.2.3.4\"";
    let host = "\"k3s.io/hostname\":\"test-node.example.com\"";
    var info = cloud_kube::Instance { provider: "old", .. };
    assert(cloud_kube::instance_metadata("test-node", str(head, "}}"), info) == -11 && info.provider[..] == "old");
    for count in 1..4 {
        var body = str(head, ",\"annotations\":{", v4);
        if count >= 2 { body.append(str(",", ext)); }
        if count == 3 { body.append(str(",", host)); }
        body.append("}}}");
        assert(cloud_kube::instance_metadata("test-node", body, info) == 0);
        assert(info.machine_type[..] == "k3s" && info.provider[..] == "k3s://test-node" && info.addresses.len == count);
        let kinds = ["InternalIP", "ExternalIP", "Hostname"];
        let values = ["10.0.0.1", "1.2.3.4", "test-node.example.com"];
        for i in count { assert(info.addresses[i].kind[..] == kinds[i] && info.addresses[i].address[..] == values[i]); }
    }
    let custom = str(head, ",\"annotations\":{", v4, "},\"labels\":{\"node.kubernetes.io/instance-type\":\"test.t1\",\"topology.kubernetes.io/zone\":\"zone\",\"topology.kubernetes.io/region\":\"region\"}},\"spec\":{\"providerID\":\"test://i-abc\"}}");
    assert(cloud_kube::instance_metadata("test-node", custom, info) == 0 && info.addresses.len == 1);
    assert(info.provider[..] == "test://i-abc" && info.machine_type[..] == "test.t1" && info.region[..] == "region" && info.zone[..] == "zone");
    var doc = str("keep");
    let blocked = str(head, ",\"annotations\":{", v4, "}},\"spec\":{\"taints\":[{\"key\":\"node.cloudprovider.kubernetes.io/uninitialized\",\"effect\":\"NoSchedule\"}]}}");
    assert(cloud_kube::instance_plan("test-node", blocked, doc, info) == -13 && doc[..] == "keep" && info.zone[..] == "zone");
    var many = str(head, ",\"annotations\":{\"k3s.io/internal-ip\":\"a");
    for i in 64 { many.append(",a"); } many.append("\"}}}");
    assert(cloud_kube::instance_metadata("test-node", many, info) == -2 && info.provider[..] == "test://i-abc");
    var source = cloud_kube::Instance { .. };
    for address in ["1.2.3.4", "5.6.7.8", "abcd::ef01", "abcd:abc:ab::1", "0.0.0.0", "::"] { assert(cloud_kube::instance_add(source, "InternalIP", address)); }
    assert(cloud_kube::instance_add(source, "ExternalIP", "1.2.3.4"));
    assert(cloud_kube::instance_add(source, "Hostname", "worker"));
    for bad in ["", " ", "blah", " 1.2.3.4   ", "1.2.3", "1.2.3.0/24", "1.2.3.4,not-an-IPv6-address", "abcd::ef01 , 1.2.3.4", "1.2.3.4,5.6.7.8", "abcd::1,abcd::2", "1.2.3.4,::", "0.0.0.0,abcd::1", "abcd::ef01 , 1.2.3.4, something else", "1.2.3.4,abcd::1,5.6.7.8", "1.2.3.256", "abcd:::ef01", "1.2.3.4,"] {
        assert(cloud_kube::select_addresses(bad, source, info) == -12 && info.zone[..] == "zone");
    }
    for single in ["1.2.3.4", "01.2.3.004", "::ffff:1.2.3.4", "::ffff:102:304"] {
        assert(cloud_kube::select_addresses(single, source, info) == 0 && info.addresses.len == 3);
        assert(info.addresses[0].kind[..] == "InternalIP" && info.addresses[1].kind[..] == "ExternalIP" && info.addresses[2].kind[..] == "Hostname");
    }
    for single in ["0.0.0.0", "abcd::ef01", "abcd:0abc:00ab:0000:0000::1"] {
        assert(cloud_kube::select_addresses(single, source, info) == 0 && info.addresses.len == 3);
    }
    assert(cloud_kube::select_addresses("1.2.3.4,abcd::ef01", source, info) == 0 && info.addresses.len == 4 && info.addresses[2].address[..] == "abcd::ef01");
}

fn cloud_init_checks() {
    let prefix = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n\",\"uid\":\"u\",\"resourceVersion\":\"7\"";
    let cloud = "{\"key\":\"node.cloudprovider.kubernetes.io/uninitialized\",\"effect\":\"NoSchedule\"}";
    let cloud2 = "{\"key\":\"node.cloudprovider.kubernetes.io/uninitialized\",\"effect\":\"NoExecute\"}";
    let keep = "{\"key\":\"reserved\",\"value\":\"a\",\"effect\":\"NoSchedule\"}";
    let tail = str("},\"spec\":{\"taints\":[", cloud, ",", keep, ",", cloud2, "]}}");
    let input = str(prefix, ",\"annotations\":{\"k3s.io/internal-ip\":\"10.0.0.1\"}", tail);
    var patch = str("old"); var plan = cloud_kube::CloudPlan { uid: "old", .. };
    assert(cloud_kube::cloud_plan("n", str(prefix, tail), patch, plan) == -11);
    assert(cloud_kube::bound_cloud_plan("n", str(prefix, tail), "replacement", patch, plan) == -14);
    assert(patch[..] == "old" && plan.uid[..] == "old");
    assert(cloud_kube::cloud_plan("n", input, patch, plan) == 0 && plan.uid[..] == "u");
    assert(starts_with(patch, "[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"u\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"7\"}"));
    assert(find(patch, "/spec/providerID") >= 0 && find(patch, "/metadata/labels/node.kubernetes.io~1instance-type") >= 0);
    assert(ends_with(patch, "{\"op\":\"remove\",\"path\":\"/spec/taints/2\"},{\"op\":\"remove\",\"path\":\"/spec/taints/0\"}]"));
    let head = str(prefix, ",\"labels\":{\"node.kubernetes.io/instance-type\":\"k3s\",\"beta.kubernetes.io/instance-type\":\"k3s\"}},\"spec\":{\"providerID\":\"k3s://n\",\"taints\":[");
    var confirmed = str("old");
    for bad in ["", "{\"key\":\"reserved\",\"effect\":\"NoSchedule\"}", "{\"key\":\"bad\",\"effect\":\"NoSchedule\"}", "{\"key\":\"reserved\",\"value\":\"a\",\"effect\":\"NoExecute\"}"] {
        var rejected = str("old");
        assert(cloud_kube::cloud_ack("n", plan, 200, str(head, bad, "]}}"), rejected) == -4 && rejected[..] == "old");
    }
    let reply = str(head, keep, "]}}");
    assert(cloud_kube::cloud_ack("n", plan, 200, reply, confirmed) == 0 && confirmed[..] == reply[..]);
    assert(cloud_kube::cloud_plan("n", confirmed, patch, plan) == 0 && patch.len == 0);
    var many = str(prefix, "},\"spec\":{\"taints\":[", keep);
    for i in 64 { many.append(str(",", keep)); } many.append("]}}");
    assert(cloud_kube::cloud_plan("n", many, patch, plan) == -4 && patch.len == 0);
    let empty = str(prefix, ",\"labels\":{\"failure-domain.beta.kubernetes.io/zone\":\"\"}}}");
    assert(cloud_kube::cloud_plan("n", empty, patch, plan) == 0 && find(patch, "/metadata/labels/topology.kubernetes.io~1zone\",\"value\":\"\"") >= 0);
}

fn lb_checks() {
    let id = "35a5ccb3-0011";
    assert(cloud_kube::lb_name("a-service", id)[..] == "svclb-a-service-35a5ccb3");
    assert(cloud_kube::lb_name("a-service-with-a-very-veeeeeery-long-yet-valid-name", id)[..] == "svclb-a-service-with-a-very-veeeeeery-long-yet-valid-n-35a5ccb3");
    assert(cloud_kube::lb_name("a-service-with-a-name-with-inconvenient------------hypens", id)[..] == "svclb-a-service-with-a-name-with-inconvenient-35a5ccb3");
    assert(cloud_kube::lb_name("a", "short").len == 0);
    let base = "{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"namespace\":\"default\",\"name\":\"web\",\"uid\":\"abc\",\"resourceVersion\":\"9\"},\"spec\":{";
    let svc = str(base, "\"type\":\"LoadBalancer\",\"ipFamilies\":[\"IPv6\",\"IPv4\"]}}");
    let pods = "{\"kind\":\"PodList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"2\"},\"items\":[{\"metadata\":{\"namespace\":\"sys\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"default\"}},\"spec\":{\"nodeName\":\"n\"},\"status\":{\"podIP\":\"10.1.2.3\",\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\"}]}}]}";
    let list = "{\"kind\":\"NodeList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"3\"},\"items\":[";
    let row = "{\"metadata\":{\"name\":\"n\"},\"status\":{\"addresses\":[{\"type\":\"InternalIP\",\"address\":\"10.0.0.2\"},{\"type\":\"InternalIP\",\"address\":\"10.0.0.11\"},{\"type\":\"InternalIP\",\"address\":\"2001:db8::1\"},{\"type\":\"InternalIP\",\"address\":\"10.0.0.2\"}]}}";
    let nodes = str(list, row, "]}");
    var view = cloud_kube::ServiceView { .. }; var patch = str("");
    assert(cloud_kube::lb_plan("default", "web", "sys", svc, pods, nodes, "", false, patch, view) == 0);
    let expected = "{\"metadata\":{\"uid\":\"abc\",\"resourceVersion\":\"9\"},\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"2001:db8::1\"},{\"ip\":\"10.0.0.11\"},{\"ip\":\"10.0.0.2\"}]}}}";
    assert(patch[..] == expected && view.ingress.len == 3);
    let page = "{\"kind\":\"NodeList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"3\",\"continue\":\"next\"},\"items\":[]}";
    assert(cloud_kube::lb_plan("default", "web", "sys", svc, pods, page, "", false, patch, view) == -4);
    assert(cloud_kube::lb_plan("default", "web", "sys", svc, pods, str(list, row, ",", row, "]}"), "", false, patch, view) == -4);
    assert(cloud_kube::lb_plan("default", "web", "sys", svc, "{}", nodes, "", false, patch, view) == -4);
    assert(cloud_kube::lb_plan("default", "web", "sys", str(base, "\"type\":\"LoadBalancer\",\"loadBalancerClass\":\"other\"}}"), pods, nodes, "", false, patch, view) == -15);
    assert(patch[..] == expected && view.ingress.len == 3);
    assert(cloud_kube::lb_plan("default", "web", "sys", svc, pods, str(list, "]}"), "", false, patch, view) == 0 && patch.len == 0 && view.ingress.len == 0);
    var pool = cloud_kube::ServiceView { .. };
    for i in 128 { assert(cloud_kube::lb_insert(pool, str("10.0.0.", i))); }
    assert(cloud_kube::lb_insert(pool, "10.0.0.12") && !cloud_kube::lb_insert(pool, "10.0.0.129") && pool.ingress.len == 128);
}
fn daemon_checks() {
    assert(cloud_kube::ds_range("10.1.2.3/8") == "10.0.0.0/8");
    assert(cloud_kube::ds_range("2001:db8:1::ab/64") == "2001:db8:1::/64");
    assert(cloud_kube::ds_range("10.0.0.0/33").len == 0);
    var enabled = false;
    let list = "{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"1\"},\"items\":[{\"metadata\":{\"labels\":{\"svccontroller.k3s.cattle.io/enablelb\":\"false\"}}}]}";
    assert(cloud_kube::ds_selector(list, enabled) == 0 && enabled);
    assert(cloud_kube::ds_selector("{}", enabled) < 0 && enabled);
    let prefix = "{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"default\",\"uid\":\"abcdef12-1234\",\"resourceVersion\":\"1\",\"labels\":{\"svccontroller.k3s.cattle.io/lbpool\":\"blue\"}},\"spec\":{\"type\":\"LoadBalancer\",\"ipFamilies\":[\"IPv4\",\"IPv6\"],\"clusterIPs\":[\"10.0.0.5\",\"fd00::5\"],\"ports\":[";
    let port = "{\"protocol\":\"TCP\",\"port\":80,\"nodePort\":30080}";
    var doc = str("");
    assert(cloud_kube::ds_manifest("default", "web", "kube-system", str(prefix, port, "]}}"), true, "example.invalid/lb:v1", doc) == 0);
    assert(find(doc, "10.0.0.5,fd00::5") > 0 && find(doc, "lbpool.svccontroller.k3s.cattle.io/blue") > 0 && find(doc, "nodeSelector\"") > 0);
    assert(cloud_kube::ds_manifest("default", "web", "kube-system", str(prefix, port, "],\"externalTrafficPolicy\":\"Local\"}}"), false, "example.invalid/lb:v1", doc) == 0);
    assert(find(doc, "status.hostIPs") > 0 && find(doc, "30080") > 0 && find(doc, "nodeSelector\"") < 0);
    let saved = copy(doc);
    assert(cloud_kube::ds_manifest("default", "web", "kube-system", str(prefix, port, ",", port, "]}}"), true, "example.invalid/lb:v1", doc) < 0 && doc == saved);
}
fn controller_checks() {
    let head = "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"42\"},\"items\":[";
    let ds = "{\"metadata\":{\"name\":\"svclb-web-abcdef12\",\"namespace\":\"lb\",\"uid\":\"ds\",\"resourceVersion\":\"11\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"app\"},\"annotations\":{\"kense.io/service-uid\":\"abcdef12-old\"}},\"spec\":{}}";
    let foreign = "{\"metadata\":{\"name\":\"foreign\",\"namespace\":\"lb\",\"uid\":\"other\",\"resourceVersion\":\"12\"},\"spec\":{}}";
    var inventory = cloud_kube::LBInventory { .. };
    let doc = str(head, foreign, ",", ds, "]}");
    assert(cloud_kube::lb_inventory("other", "lb", doc, true, inventory) == 0 && inventory.keys.len == 0);
    assert(cloud_kube::lb_inventory("app", "lb", doc, true, inventory) == 0 && inventory.keys.len == 1);
    assert(cloud_kube::lb_inventory("app", "lb", str(head, ds, ",", ds, "]}"), true, inventory) < 0 && inventory.keys.len == 1);
    let key = inventory.keys[0];
    assert(key.uid[..] == "abcdef12-old" && !cloud_kube::lb_retired(key, inventory));
    let svc = "{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"namespace\":\"app\",\"name\":\"web\",\"uid\":\"abcdef12-old\",\"resourceVersion\":\"1\"},\"spec\":{\"type\":\"LoadBalancer\"";
    assert(cloud_kube::lb_confirm_retired(key, 200, str(svc, "}}")) == -15);
    assert(cloud_kube::lb_confirm_retired(key, 200, str(svc, ",\"loadBalancerClass\":\"custom\"}}")) == 0);
    assert(cloud_kube::lb_confirm_retired(key, 403, "") == 403 && cloud_kube::lb_confirm_retired(key, 404, "") == 0);
    assert(cloud_kube::lb_confirm_retired(key, 200, "{}") == -4);
    var wait = 100;
    for i in 15 { wait = cloud_kube::lb_delay(100, wait, 503); }
    assert(wait == 60000 && cloud_kube::lb_delay(100, wait, 0) == 100);
    var last = cloud_kube::LBRound { services: 7, .. };
    var identity = cloud_kube::NodeIdentity { .. };
    assert(cloud_kube::run_lb("127.0.0.1", 1, "localhost", 100, "", identity, "app", "lb", "img", false, 0, 0, last) == -1 && last.services == 7);
}
fn event_checks() {
    var q = cloud_kube::LBQueue { versions: [1; 5], reload: false, .. };
    assert(cloud_kube::lb_add(q, "app", "web") == 0 && cloud_kube::lb_add(q, "app", "web") == 0 && q.jobs.len == 1);
    assert(cloud_kube::lb_add(q, "other", "web") == 0 && q.jobs.len == 2);
    assert(cloud_kube::lb_done(q, 0, 100, 409) && q.jobs[0].ns[..] == "other" && q.jobs[1].due == 350);
    assert(!cloud_kube::lb_done(q, 1, 349, 0) && q.jobs.len == 2);
    assert(cloud_kube::lb_done(q, 0, 200, 0) && cloud_kube::lb_ready(q, 349) == -1);
    assert(cloud_kube::lb_done(q, 0, 350, -4) && q.jobs[0].due == 850);
    assert(cloud_kube::lb_done(q, 0, 850, 0) && q.jobs.len == 0);
    let row = "{\"type\":\"DELETED\",\"object\":{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"namespace\":\"app\",\"name\":\"web\",\"uid\":\"abc\",\"resourceVersion\":\"3\"}}}\n";
    let expired = "{\"type\":\"ERROR\",\"object\":{\"kind\":\"Status\",\"code\":410}}\n";
    assert(cloud_kube::lb_batch(q, 0, "app", "lb", 200, str(row, expired)) == 410 && q.versions[0] == 1 && q.jobs.len == 0);
    assert(cloud_kube::lb_batch(q, 0, "app", "lb", 200, str(row, "{")) == -4 && q.versions[0] == 1 && q.jobs.len == 0);
    assert(cloud_kube::lb_batch(q, 1, "app", "lb", 200, row) == -4 && q.versions[1] == 1);
    for i in 512 { assert(cloud_kube::lb_add(q, "other", str("job-", i)) == 0); }
    assert(cloud_kube::lb_batch(q, 0, "app", "lb", 200, row) == -2 && q.versions[0] == 1 && q.jobs.len == 512);
    assert(cloud_kube::lb_done(q, 0, 1000, 0) && cloud_kube::lb_batch(q, 0, "app", "lb", 200, str(row, row)) == 0);
    assert(q.jobs.len == 512 && q.versions[0] == 3 && q.jobs[511].name[..] == "web");
}
fn paging_checks() {
    let first = "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"52\",\"continue\":\"a+/=\"},\"items\":[{\"metadata\":{\"uid\":\"abcdef12-1\",\"namespace\":\"app\",\"name\":\"web\",\"resourceVersion\":\"12\"},\"spec\":{\"type\":\"LoadBalancer\"}}]}";
    let middle = "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"52\",\"continue\":\"b\"},\"items\":[]}";
    let last = "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"52\"},\"items\":[]}";
    let duplicate = "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"52\"},\"items\":[{\"metadata\":{\"uid\":\"abcdef12-2\",\"namespace\":\"app\",\"name\":\"web\",\"resourceVersion\":\"13\"},\"spec\":{\"type\":\"LoadBalancer\"}}]}";
    assert(cloud_kube::lb_page_query(64, "a+/=") == "limit=64&continue=a%2B%2F%3D");
    assert(cloud_kube::lb_page_query(0, "").len == 0 && cloud_kube::lb_page_query(1, "x\n").len == 0);
    var state = cloud_kube::LBPages { .. };
    assert(cloud_kube::lb_page(state, "app", "sys", 0, "", 200, first) == 0 && !state.complete && state.inventory.keys.len == 1);
    assert(cloud_kube::lb_page(state, "app", "sys", 0, "a+/=", 200, duplicate) == -4 && state.pages == 1);
    assert(cloud_kube::lb_page(state, "app", "sys", 0, "a+/=", 200, middle) == 0);
    assert(cloud_kube::lb_page(state, "app", "sys", 0, "b", 200, first) == -4 && state.cursor[..] == "b");
    assert(cloud_kube::lb_page(state, "app", "sys", 3, "b", 200, last) == -1);
    var stale = state;
    assert(cloud_kube::lb_page(stale, "app", "sys", 0, "b", 410, last) == 410 && stale.expired);
    assert(cloud_kube::lb_page(stale, "app", "sys", 0, "b", 200, last) == -1 && !stale.complete);
    assert(cloud_kube::lb_page(state, "app", "sys", 0, "b", 200, last) == 0 && state.complete && state.pages == 3 && state.inventory.keys.len == 1 && state.inventory.keys[0].uid[..] == "abcdef12-1");
    assert(cloud_kube::lb_page(state, "app", "sys", 0, "", 200, first) == -1);
    var bounded = cloud_kube::LBPages { .. };
    for n in 63 {
        let token = str("p", n);
        let cursor = str(bounded.cursor);
        let row = str("{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"52\",\"continue\":\"", token, "\"},\"items\":[]}");
        assert(cloud_kube::lb_page(bounded, "app", "sys", 3, cursor, 200, row) == 0);
    }
    let overflow = "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"52\",\"continue\":\"p63\"},\"items\":[]}";
    let end = "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"52\"},\"items\":[]}";
    assert(cloud_kube::lb_page(bounded, "app", "sys", 3, "p62", 200, overflow) == -2 && bounded.pages == 63);
    assert(cloud_kube::lb_page(bounded, "app", "sys", 3, "p62", 200, end) == 0 && bounded.complete && bounded.pages == 64);
}
fn resume_queue_checks() {
    let root = str("lb-state-", random_seed());
    assert(make_dir(root));
    let binding = cloud_kube::lb_binding("localhost", 6443, "cert", "system-uid", "", "lb", "image", false);
    var state = cloud_kube::LBProgress { stream: 3, seeded: clock_ns() / 1000000, .. };
    state.queue.reload = false; state.queue.versions = [10, 20, 30, 40, 50];
    for i in 512 { assert(cloud_kube::lb_add(state.queue, "default", str("svc-", i)) == 0); }
    assert(cloud_kube::lb_done(state.queue, 0, clock_ns() / 1000000, 409));
    assert(cloud_kube::lb_save(root, binding, state) == 0);
    var restored = cloud_kube::LBProgress { .. };
    assert(cloud_kube::lb_restore(root, binding, restored) == 0);
    assert(restored.stream == 3 && restored.queue.jobs.len == 512 && restored.queue.jobs[0].name[..] == "svc-1" && restored.queue.jobs[511].name[..] == "svc-0" && restored.queue.jobs[511].delay == 250);
    let path = str(root, "/servicelb.state");
    var raw = str(""); assert(read_file(path, raw));
    raw[raw.len - 1] = 88;
    assert(write_file_atomic(path, raw) && cloud_kube::lb_restore(root, binding, restored) == -8 && restored.stream == 3);
    assert(delete_file(path) && delete_dir(root));
    let head = "{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSliceList\",\"metadata\":{\"resourceVersion\":\"5\"},\"items\":[{\"metadata\":{\"namespace\":\"app\",\"labels\":{\"kubernetes.io/service-name\":\"web\"}},\"endpoints\":";
    var hosts = cloud_kube::LBNodes { .. };
    assert(cloud_kube::lb_endpoints("app", "web", str(head, "null}]}"), hosts) && hosts.names.len == 0);
    assert(!cloud_kube::lb_endpoints("app", "web", str(head, "{} }]}"), hosts));
}
fn disk_scan_checks() {
    var dir = str(""); assert(cwd(dir));
    let root = str(dir, "/disk-", random_seed());
    assert(make_dir(root)); defer delete_dir(root);
    assert(cloud_kube::snapshot_time("snapshot-one-1680000000.zip", 7) == 1680000000);
    assert(cloud_kube::snapshot_time("legacy", 7) == 7 && cloud_kube::snapshot_time("legacy-1.tmp", 7) == 7);
    var rows: cloud_kube::DiskSnapshot[>..] = [];
    let path = str(root, "/snap-101");
    assert(write_file_atomic(path, "abc")); defer delete_file(path);
    assert(cloud_kube::snapshot_scan(root, "node", rows) == 0 && rows.len == 1 && rows[0].file.created == 101);
    let link = str(root, "/linked");
    assert(symlink(path, link)); defer delete_file(link);
    assert(cloud_kube::snapshot_scan(root, "node", rows) == -8 && rows.len == 1 && rows[0].file.size == 3);
    assert(cloud_kube::snapshot_scan(link, "node", rows) == -8 && rows.len == 1);
    assert(cloud_kube::snapshot_scan(root, "s3", rows) == -1 && rows.len == 1);
}
fn s3_snapshot_checks() {
    assert(cloud_kube::snapshot_duration_s("30s") == 30 && cloud_kube::snapshot_duration_s("1m30s") == 90 && cloud_kube::snapshot_duration_s("2h") == 7200);
    assert(cloud_kube::snapshot_duration_s("0s") < 0 && cloud_kube::snapshot_duration_s("bad") < 0);
    let sec = "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"etcd-s3\"},\"data\":{\"etcd-s3-bucket\":\"azNzLXNuYXBz\",\"etcd-s3-endpoint\":\"MTI3LjAuMC4xOjMzNzk0\",\"etcd-s3-region\":\"dXMtd2VzdC0y\",\"etcd-s3-folder\":\"L3Byb2Qv\",\"etcd-s3-timeout\":\"MW0=\",\"etcd-s3-retention\":\"Mw==\",\"etcd-s3-endpoint-ca-name\":\"czMtY2E=\"}}";
    var cfg = cloud_kube::SnapshotS3Config { .. };
    assert(cloud_kube::snapshot_s3_parse_secret("etcd-s3", sec, cfg));
    assert(cfg.bucket[..] == "k3s-snaps" && cfg.endpoint[..] == "127.0.0.1:33794" && cfg.region[..] == "us-west-2" && cfg.folder[..] == "prod" && cfg.timeout_s == 60 && cfg.retention == 3 && cfg.ca_name[..] == "s3-ca");
    let cm = "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"s3-ca\"},\"binaryData\":{\"ca.der\":\"QUI=\"}}";
    assert(cloud_kube::snapshot_s3_append_ca_cm("s3-ca", cm, cfg) && cfg.ca_bundle[..] == "AB");
    let sf_ok = cloud_kube::SnapshotFile { file: "snap-1", node: "s3", location: "s3://k3s-snaps/prod/snap-1", bucket: "k3s-snaps", prefix: "prod", created: 100, size: 10, ready: true, .. };
    let sf_sib = cloud_kube::SnapshotFile { file: "snap-1", node: "s3", location: "s3://k3s-snaps/prod-old/snap-1", bucket: "k3s-snaps", prefix: "prod-old", created: 100, size: 10, ready: true, .. };
    assert(cloud_kube::snapshot_s3_scope("k3s-snaps", "prod", sf_ok) && !cloud_kube::snapshot_s3_scope("k3s-snaps", "prod", sf_sib));
}
fn bootstrap_token_checks() {
    let bt = cloud_kube::BootstrapToken {
        id:      "a1b2c3", secret: "0123456789abcdef", description: "k3s node join",
        expires: 0, auth_usage: true, sign_usage: true, groups: "system:bootstrappers:k3s:default-node-token", ..
    };
    let doc = cloud_kube::bootstrap_secret_doc(bt, 1700000000, 3600);
    assert(doc.len > 0 && find(doc, "\"type\":\"bootstrap.kubernetes.io/token\"") >= 0 && find(doc, "\"name\":\"bootstrap-token-a1b2c3\"") >= 0);
    var bad = bt; bad.groups = "system:masters";
    assert(cloud_kube::bootstrap_secret_doc(bad, 1700000000, 3600).len == 0);
    let saved_json = "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"bootstrap.kubernetes.io/token\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"bootstrap-token-a1b2c3\",\"uid\":\"u1\",\"resourceVersion\":\"9\"},\"data\":{\"token-id\":\"YTFiMmMz\",\"token-secret\":\"MDEyMzQ1Njc4OWFiY2RlZg==\",\"usage-bootstrap-authentication\":\"dHJ1ZQ==\",\"usage-bootstrap-signing\":\"dHJ1ZQ==\",\"auth-extra-groups\":\"c3lzdGVtOmJvb3RzdHJhcHBlcnM6azNzOmRlZmF1bHQtbm9kZS10b2tlbg==\"}}";
    var dec = cloud_kube::BootstrapToken { .. };
    assert(cloud_kube::bootstrap_secret_decode(saved_json, dec) && dec.id[..] == "a1b2c3" && dec.auth_usage && dec.sign_usage && dec.groups[..] == "system:bootstrappers:k3s:default-node-token");
}
fn dynamiclistener_checks() {
    var kout = str("");
    assert(cloud_kube::dyn_cn_key("*.example.com", kout) && kout[..] == "listener.cattle.io/cn-_.example.com-36b9f3");
    assert(cloud_kube::dyn_san_covered("api.example.com", "*.example.com"));
    assert(!cloud_kube::dyn_san_covered("a.b.example.com", "*.example.com"));
    let cur = cloud_kube::DynCertSecret {
        ns:          "kube-system", name: "k3s-serving", uid: "u1", revision: "10",
        fingerprint: "SHA1=A9993E364706816ABA3E25717850C26C9CD0D89D", is_static: true, sans: "localhost",
    };
    var merged = str("");
    assert(cloud_kube::dyn_plan_action(true, cur, "10.43.0.1", "", false, false, 10, true, merged) == 3 && merged.len == 0);
    var dyn_cur = cur; dyn_cur.is_static = false;
    assert(cloud_kube::dyn_plan_action(true, dyn_cur, "*.evil.com\n10.43.0.1", "", false, false, 10, false, merged) == 2 && merged[..] == "localhost\n10.43.0.1");
    let doc = cloud_kube::dyn_secret_doc(dyn_cur, "CERTPEM", "KEYPEM");
    assert(doc.len > 0 && find(doc, "\"type\":\"kubernetes.io/tls\"") >= 0);
    let saved = "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"kubernetes.io/tls\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"k3s-serving\",\"uid\":\"u1\",\"resourceVersion\":\"11\",\"annotations\":{\"listener.cattle.io/cn-localhost\":\"localhost\",\"listener.cattle.io/cn-_.example.com-36b9f3\":\"*.example.com\",\"listener.cattle.io/fingerprint\":\"SHA1=A9993E364706816ABA3E25717850C26C9CD0D89D\"}},\"data\":{\"tls.crt\":\"Q0VSVFBFTQ==\",\"tls.key\":\"S0VZUEVN\"}}";
    var dec = cloud_kube::DynCertSecret { .. }; var crt = str(""); var key = str("");
    assert(cloud_kube::dyn_secret_decode(saved, dec, crt, key) && !dec.is_static && crt[..] == "CERTPEM" && key[..] == "KEYPEM" && find(dec.sans, "*.example.com") >= 0);
}

fn kube_split_mock(port_s: const u8[:]) {
    let port, ok = parse_int(port_s); assert(ok);
    let l = net::listen_tcp("127.0.0.1", port as i32); assert(l > 0); defer net::close(l);
    write_stderr("READY\n");
    let p1 = net::accept(l, 3000); assert(p1 > 0);
    var req = str(""); let _ = net::read(p1, req, 1024);
    assert(net::write_all(p1, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na"));
    sleep_ms(30);
    assert(net::write_all(p1, "\r\n0\r\n\r\n"));
    net::close(p1);
}

fn kube_api_http_resp(status: const u8[:], body: const u8[:]) -> u8[>..] {
    return str("HTTP/1.1 ", status, "\r\nContent-Type: application/json\r\nContent-Length: ", body.len, "\r\nConnection: close\r\n\r\n", body);
}

fn kube_api_mock(port_s: const u8[:]) {
    let CA_DER = "\x30\x82\x01\x8b\x30\x82\x01\x32\xa0\x03\x02\x01\x02\x02\x14\x41\xc3\xb9\xed\xe9\x94\xf0\xe9\x20\xdc\xf0\xd4\xc1\xe0\x69\x01\xb1\xaa\x16\xb5\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x33\x32\x30\x36\x31\x31\x31\x33\x32\x38\x34\x38\x5a\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x1b\x24\x39\xab\x54\x79\x99\x11\x47\x6c\x2d\x44\x84\x5c\xc2\x7c\x23\x9f\x0f\x79\x39\x9b\xae\xe1\x2a\xe9\x22\x35\xc8\x9b\x36\x93\xc7\x40\x0d\xab\x3e\xb2\xfb\x3f\xcf\xbe\x9d\xd6\x9e\x55\x87\xcf\x83\x3b\xab\xec\xed\x63\x1d\xaf\x55\x48\xa8\x04\x92\xe4\xf1\x3d\xa3\x66\x30\x64\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x69\xe7\x1f\x28\x42\x79\x43\x78\x03\x60\x80\x96\x71\x03\xd4\xf2\x29\xb7\x44\x9d\x29\x40\xb1\xc8\xbf\x03\xc8\x55\xc6\x0b\x81\x2b\x02\x20\x6d\x64\x93\xfc\x0d\xdf\x8b\xff\x45\x9f\xac\x36\x88\x11\x28\xc5\x10\x6c\xe1\xb7\xe1\xef\x80\x43\xb2\x0d\xc5\x86\x1a\x63\x3b\x7a";
    let SRV_SEC1 = "\x30\x77\x02\x01\x01\x04\x20\xb8\x94\xdf\x3e\x60\x46\x0f\x7c\x8f\x0b\xe3\x45\x49\x97\xac\xf9\x21\x7d\xd0\x1d\xdb\xad\xc9\xfb\xe9\x06\xb9\x62\x72\xf7\x09\x6a\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55";
    let SRV_DER = "\x30\x82\x01\xc4\x30\x82\x01\x6b\xa0\x03\x02\x01\x02\x02\x14\x70\x98\xaf\xb1\x7a\x9b\xe8\x06\x73\xa5\x15\x9f\x47\x93\x4f\x22\x1c\xb2\x4a\xdd\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x32\x39\x30\x39\x31\x35\x31\x33\x32\x38\x34\x38\x5a\x30\x14\x31\x12\x30\x10\x06\x03\x55\x04\x03\x0c\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x50\xf3\xae\x49\xe8\x5f\xe4\x71\x52\x76\xa1\x71\xe8\xda\x62\x72\xe9\xb0\xd2\x27\xe3\x7d\x92\x45\x43\x19\x30\xfd\x74\x2b\xbf\x8e\x5a\x51\x07\x61\xaf\x0b\xc8\x8f\x01\x65\xe7\xb3\x01\x2a\xc6\xa4\x1c\xf2\x98\x7f\xf4\x49\x2b\xb7\x2e\xd1\x9d\x16\x7c\x26\x78\x55\xa3\x81\x9c\x30\x81\x99\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x1d\x06\x03\x55\x1d\x25\x04\x16\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1a\x06\x03\x55\x1d\x11\x04\x13\x30\x11\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x87\x04\x7f\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x93\x91\x23\x27\xf7\x8d\x46\x79\xbd\xd2\x8e\x19\x10\xe5\x8f\x33\x88\x58\x7a\xf6\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x56\x63\x30\x3f\xa4\x1e\x9c\x7e\x2a\xa8\x6f\x06\x26\x27\x48\x0f\xad\x67\xbb\x6f\x9f\x69\x08\x16\x2a\xfa\xcc\xb6\x4a\x57\xb1\x8e\x02\x20\x0b\x9b\x11\x06\xf3\x6c\xa8\x3a\x4a\xa6\xbf\x57\x95\x74\xfa\x86\x7e\x57\x4b\x02\x2f\xc9\x2c\x82\xa3\xa1\x7a\x87\x53\xcd\xdc\xda";
    var ca_b64 = str(""); base64::encode(ca_b64, CA_DER);
    let ca_pem = str("-----BEGIN CERTIFICATE-----\n", ca_b64, "\n-----END CERTIFICATE-----\n");

    let port, ok = parse_int(port_s); assert(ok);
    let l = net::listen_tcp("127.0.0.1", port as i32); assert(l > 0); defer net::close(l);
    write_stderr("READY\n");

    var node_created = false;
    var node_rv: i64 = 0;
    var node_beat = str("");
    var node_trans = str("");
    var lease_created = false;
    var lease_rv: i64 = 0;
    var lease_renew = str("");
    var ns_created = false;
    var sa_created = false;
    var old_ds_deleted = false;
    var web_ds_saved = str("");
    var web_ds_rv: i64 = 0;
    var web_ds_drift = false;
    var svc_has_ingress = false;

    let bob:  u8[32] = [93, 171, 8, 126, 98, 74, 138, 75, 121, 225, 127, 139, 131, 128, 14, 230, 111, 59, 177, 41, 38, 24, 182, 253, 28, 47, 139, 39, 255, 136, 224, 235];
    let bpub: u8[32] = [222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67, 200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79];

    for conn in 120 {
        let peer = net::accept(l, 5000);
        if peer <= 0 { break; }
        let _ = net::set_timeout(peer, 3000, 3000);
        var ch_rec = str("");
        var got_ch = true;
        while ch_rec.len < 5 { if net::read(peer, ch_rec, 5 - ch_rec.len) <= 0 { got_ch = false; break; } }
        if !got_ch { net::close(peer); continue; }
        let ch_end = 5 + kube_crypto_tls::big(ch_rec, 3, 2);
        while ch_rec.len < ch_end { if net::read(peer, ch_rec, ch_end - ch_rec.len) <= 0 { got_ch = false; break; } }
        if !got_ch { net::close(peer); continue; }
        let ch = ch_rec[5..];
        let cli_pub = ch[ch.len - 32..];
        var shared: u8[32] = [0; 32];
        if !kube_crypto_tls::x25519(bob, cli_pub, shared) { net::close(peer); continue; }
        var sh = str("\x02\x00\x00\x56\x03\x03");
        for i in 32 { sh.push((32 + i) as u8); }
        sh.append("\x00\x13\x03\x00\x00\x2e\x00\x33\x00\x24\x00\x1d\x00\x20");
        sh.append(bpub);
        sh.append("\x00\x2b\x00\x02\x03\x04");
        var sh_rec = str("\x16\x03\x03\x00\x5a"); sh_rec.append(sh);
        if !kube_crypto_tls::write_all(peer, sh_rec) { net::close(peer); continue; }

        var hello = str(ch); hello.append(sh);
        let zeros: u8[32] = [0; 32];
        let early = kube_crypto_tls::auth(zeros, zeros);
        let empty = kube_crypto_tls::sha256("");
        let salt = kube_crypto_tls::derive(early, "derived", empty, 32);
        let hand = kube_crypto_tls::auth(salt, shared);
        let hh = kube_crypto_tls::sha256(hello);
        let hs = kube_crypto_tls::derive(hand, "s hs traffic", hh, 32);
        var srv_hs = kube_crypto_tls::Session { .. }; kube_crypto_tls::install(srv_hs, hs);

        var flight = str("\x08\x00\x00\x02\x00\x00");
        // CertificateRequest asking for 0x0403 (works for mutual P-256, handshake empty-cert, and discovery!)
        flight.append("\x0d\x00\x00\x20\x00\x00\x1d\x00\x0d\x00\x04\x00\x02\x04\x03\x00\x32\x00\x04\x00\x02\x04\x03\x00\x2f\x00\x05\x00\x03\x00\x01x\x00\x05\x00\x00");
        var cert_msg = str("");
        kube_crypto_tls::put16(cert_msg, 0x0b00); kube_crypto_tls::put16(cert_msg, SRV_DER.len + 9);
        kube_crypto_tls::put16(cert_msg, 0); kube_crypto_tls::put16(cert_msg, SRV_DER.len + 5);
        cert_msg.push(0); kube_crypto_tls::put16(cert_msg, SRV_DER.len); cert_msg.append(SRV_DER); kube_crypto_tls::put16(cert_msg, 0);
        flight.append(cert_msg);
        var tr = str(hello); tr.append(flight);
        var to_sign = str(""); for i in 64 { to_sign.push(32); }
        to_sign.append("TLS 1.3, server CertificateVerify"); to_sign.push(0); to_sign.append(kube_crypto_tls::sha256(tr));
        var sig = str("");
        assert(kube_crypto_ecdsa::sign_p256(SRV_SEC1[7..39], SRV_SEC1[56..], to_sign, sig));
        var cv = str("");
        kube_crypto_tls::put16(cv, 0x0f00); kube_crypto_tls::put16(cv, sig.len + 4);
        kube_crypto_tls::put16(cv, 0x0403); kube_crypto_tls::put16(cv, sig.len); cv.append(sig);
        flight.append(cv); tr.append(cv);
        let fkey = kube_crypto_tls::derive(hs, "finished", "", 32);
        let fin_mac = kube_crypto_tls::auth(fkey, kube_crypto_tls::sha256(tr));
        flight.append("\x14\x00\x00\x20"); flight.append(fin_mac);
        tr.append("\x14\x00\x00\x20"); tr.append(fin_mac);
        var srec = str(""); assert(kube_crypto_tls::protect(srv_hs, 22, flight, srec));
        if !kube_crypto_tls::write_all(peer, srec) { net::close(peer); continue; }

        var cfin = str("");
        if !kube_crypto_tls::receive_record(peer, cfin) { net::close(peer); continue; }
        let full = kube_crypto_tls::sha256(tr);
        let next = kube_crypto_tls::derive(hand, "derived", empty, 32);
        let master = kube_crypto_tls::auth(next, zeros);
        let s_app = kube_crypto_tls::derive(master, "s ap traffic", full, 32);
        let c_app = kube_crypto_tls::derive(master, "c ap traffic", full, 32);
        var srv_tx = kube_crypto_tls::Session { .. }; kube_crypto_tls::install(srv_tx, s_app);
        var srv_rx = kube_crypto_tls::Session { .. }; kube_crypto_tls::install(srv_rx, c_app);

        var req_plain = str("");
        var clen:    i64 = 0;
        var hdr_end: i64 = -1;
        for step in 16 {
            var creq = str("");
            if !kube_crypto_tls::receive_record(peer, creq) { break; }
            if !kube_crypto_tls::decrypt(srv_rx, creq, 23, req_plain) { break; }
            if hdr_end < 0 {
                hdr_end = find(req_plain, "\r\n\r\n");
                if hdr_end >= 0 {
                    let hdrs = req_plain[..hdr_end];
                    for line in split(hdrs, "\r\n") {
                        if starts_with(line, "Content-Length: ") {
                            let n, nok = parse_int(line[16..]);
                            if nok { clen = n; }
                        }
                    }
                }
            }
            if hdr_end >= 0 && req_plain.len >= hdr_end + 4 + clen { break; }
        }
        if hdr_end < 0 { net::close(peer); continue; }
        let first_eol = find(req_plain, "\r\n");
        let req_line = req_plain[..first_eol];
        let parts = split(req_line, ' ');
        let verb = parts[0];
        let path = parts[1];
        let body = req_plain[hdr_end + 4..];

        var resp = str("");
        if path == "/__quit" {
            resp = kube_api_http_resp("200 OK", "bye");
        } else if path == "/__drift" {
            web_ds_drift = true;
            resp = kube_api_http_resp("200 OK", "ok");
        } else if path == "/cacerts" {
            resp = kube_api_http_resp("200 OK", ca_pem);
        } else if verb == "POST" && path == "/v1-k3s/client-kubelet.crt" {
            resp = kube_api_http_resp("200 OK", ca_pem);
        } else if path == "/v1-k3s/config" {
            resp = kube_api_http_resp("200 OK", "{\"HTTPSPort\":6443,\"SupervisorPort\":6443,\"ClusterDomain\":\"cluster.local\",\"ClusterDNS\":\"10.43.0.10\",\"ClusterDNSs\":[\"10.43.0.10\",\"fd00::10\"],\"ClusterIPRange\":{\"IP\":\"10.42.0.0\",\"Mask\":\"//8AAA==\"},\"ClusterIPRanges\":[{\"IP\":\"10.42.0.0\",\"Mask\":\"//8AAA==\"},{\"IP\":\"fd00:42::\",\"Mask\":\"//////////8AAAAAAAAAAA==\"}],\"ServiceIPRange\":{\"IP\":\"10.43.0.0\",\"Mask\":\"//8AAA==\"},\"ServiceIPRanges\":[{\"IP\":\"10.43.0.0\",\"Mask\":\"//8AAA==\"},{\"IP\":\"fd00:43::\",\"Mask\":\"//////////8AAAAAAAAAAA==\"}],\"ServiceNodePortRange\":{\"Base\":30000,\"Size\":2768},\"DisableNPC\":false}");
        } else if path == "/v1-k3s/client-ca.crt" {
            resp = kube_api_http_resp("200 OK", ca_pem);
        } else if verb == "GET" && path == "/api/v1/nodes/worker" {
            if !node_created {
                resp = kube_api_http_resp("404 Not Found", "{}");
            } else {
                var nj = str("{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"worker\",\"uid\":\"nu1\",\"resourceVersion\":\"", node_rv, "\",\"annotations\":{\"kense.io/machine-id\":\"m1\"}}");
                if node_beat.len > 0 {
                    nj.append(str(",\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"lastHeartbeatTime\":\"", node_beat, "\",\"lastTransitionTime\":\"", node_trans, "\"}]}"));
                }
                nj.push(125);
                resp = kube_api_http_resp("200 OK", nj);
            }
        } else if verb == "GET" && path == "/api/v1/nodes/conflict" {
            resp = kube_api_http_resp("404 Not Found", "{}");
        } else if verb == "POST" && path == "/api/v1/nodes" {
            if find(body, "\"name\":\"conflict\"") >= 0 {
                resp = kube_api_http_resp("409 Conflict", "{}");
            } else {
                node_created = true; node_rv = 1;
                resp = kube_api_http_resp("201 Created", "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"worker\",\"uid\":\"nu1\",\"resourceVersion\":\"1\",\"annotations\":{\"kense.io/machine-id\":\"m1\"}}}");
            }
        } else if verb == "PATCH" && path == "/api/v1/nodes/worker/status" {
            node_rv += 1;
            if find(body, "1970-01-01T00:00:10Z") >= 0 {
                node_beat = "1970-01-01T00:00:10Z";
                if node_trans.len == 0 { node_trans = "1970-01-01T00:00:10Z"; }
            } else {
                node_beat = "1970-01-01T00:00:05Z";
                node_trans = "1970-01-01T00:00:05Z";
            }
            let nj = str("{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"worker\",\"uid\":\"nu1\",\"resourceVersion\":\"", node_rv, "\",\"annotations\":{\"kense.io/machine-id\":\"m1\"}},\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\",\"lastHeartbeatTime\":\"", node_beat, "\",\"lastTransitionTime\":\"", node_trans, "\"}]} }");
            resp = kube_api_http_resp("200 OK", nj);
        } else if verb == "GET" && path == "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker" {
            if !lease_created {
                resp = kube_api_http_resp("404 Not Found", "{}");
            } else {
                let lj = str("{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":\"worker\",\"namespace\":\"kube-node-lease\",\"uid\":\"lu1\",\"resourceVersion\":\"", lease_rv, "\",\"ownerReferences\":[{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"name\":\"worker\",\"uid\":\"nu1\"}]},\"spec\":{\"holderIdentity\":\"worker\",\"leaseDurationSeconds\":40,\"renewTime\":\"", lease_renew, "\"}}");
                resp = kube_api_http_resp("200 OK", lj);
            }
        } else if verb == "POST" && path == "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases" {
            lease_created = true; lease_rv = 1; lease_renew = "1970-01-01T00:00:05.000000Z";
            let lj = "{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":\"worker\",\"namespace\":\"kube-node-lease\",\"uid\":\"lu1\",\"resourceVersion\":\"1\",\"ownerReferences\":[{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"name\":\"worker\",\"uid\":\"nu1\"}]},\"spec\":{\"holderIdentity\":\"worker\",\"leaseDurationSeconds\":40,\"renewTime\":\"1970-01-01T00:00:05.000000Z\"}}";
            resp = kube_api_http_resp("201 Created", lj);
        } else if verb == "PATCH" && path == "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/worker" {
            lease_rv += 1; lease_renew = "1970-01-01T00:00:10.000000Z";
            let lj = str("{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":\"worker\",\"namespace\":\"kube-node-lease\",\"uid\":\"lu1\",\"resourceVersion\":\"", lease_rv, "\",\"ownerReferences\":[{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"name\":\"worker\",\"uid\":\"nu1\"}]},\"spec\":{\"holderIdentity\":\"worker\",\"leaseDurationSeconds\":40,\"renewTime\":\"", lease_renew, "\"}}");
            resp = kube_api_http_resp("200 OK", lj);
        } else if verb == "GET" && path == "/api/v1/namespaces/lb" {
            if !ns_created { resp = kube_api_http_resp("404 Not Found", "{}"); }
            else { resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"lb\"}}"); }
        } else if verb == "POST" && path == "/api/v1/namespaces" {
            ns_created = true;
            resp = kube_api_http_resp("201 Created", "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"lb\"}}");
        } else if verb == "GET" && path == "/api/v1/namespaces/lb/serviceaccounts/svclb" {
            if !sa_created { resp = kube_api_http_resp("404 Not Found", "{}"); }
            else { resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\"metadata\":{\"name\":\"svclb\",\"namespace\":\"lb\"}}"); }
        } else if verb == "POST" && path == "/api/v1/namespaces/lb/serviceaccounts" {
            sa_created = true;
            resp = kube_api_http_resp("201 Created", "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\"metadata\":{\"name\":\"svclb\",\"namespace\":\"lb\"}}");
        } else if verb == "GET" && starts_with(path, "/apis/apps/v1/namespaces/lb/daemonsets?labelSelector=") {
            var items = str("");
            let only_web = find(path, "%3Dweb") >= 0;
            if !old_ds_deleted && !only_web {
                items.append("{\"metadata\":{\"name\":\"svclb-old-abcdef12\",\"namespace\":\"lb\",\"uid\":\"ds-old\",\"resourceVersion\":\"1\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"old\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"app\"},\"annotations\":{\"kense.io/service-uid\":\"abcdef12-dead\"}},\"spec\":{}}");
            }
            if web_ds_saved.len > 0 {
                if items.len > 0 { items.push(44); }
                items.append("{\"metadata\":{\"name\":\"svclb-web-abcdef12\",\"namespace\":\"lb\",\"uid\":\"ds-web\",\"resourceVersion\":\"1\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"app\"},\"annotations\":{\"kense.io/service-uid\":\"abcdef12-live\"}},\"spec\":{}}");
            }
            resp = kube_api_http_resp("200 OK", str("{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"10\"},\"items\":[", items, "]}"));
        } else if verb == "GET" && starts_with(path, "/api/v1/namespaces/app/services") && !starts_with(path, "/api/v1/namespaces/app/services/") {
            resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"10\"},\"items\":[{\"metadata\":{\"namespace\":\"app\",\"name\":\"web\",\"uid\":\"abcdef12-live\",\"resourceVersion\":\"1\"},\"spec\":{\"type\":\"LoadBalancer\"}}]}");
        } else if verb == "GET" && path == "/api/v1/namespaces/app/services/old" {
            resp = kube_api_http_resp("404 Not Found", "{}");
        } else if verb == "GET" && path == "/api/v1/namespaces/app/services/web" {
            var sj = str("{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"namespace\":\"app\",\"name\":\"web\",\"uid\":\"abcdef12-live\",\"resourceVersion\":\"1\"},\"spec\":{\"type\":\"LoadBalancer\",\"externalTrafficPolicy\":\"Local\",\"ipFamilies\":[\"IPv4\"],\"clusterIPs\":[\"10.0.0.5\"],\"ports\":[{\"protocol\":\"TCP\",\"port\":80,\"nodePort\":30080}]}");
            if svc_has_ingress {
                sj.append(",\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"10.0.0.2\"}]}}");
            }
            sj.push(125);
            resp = kube_api_http_resp("200 OK", sj);
        } else if verb == "PATCH" && path == "/api/v1/namespaces/app/services/web/status" {
            svc_has_ingress = true;
            resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"namespace\":\"app\",\"name\":\"web\",\"uid\":\"abcdef12-live\",\"resourceVersion\":\"2\"},\"spec\":{\"type\":\"LoadBalancer\",\"externalTrafficPolicy\":\"Local\",\"ipFamilies\":[\"IPv4\"],\"clusterIPs\":[\"10.0.0.5\"],\"ports\":[{\"protocol\":\"TCP\",\"port\":80,\"nodePort\":30080}]},\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"10.0.0.2\"}]}}}");
        } else if verb == "GET" && path == "/apis/apps/v1/namespaces/lb/daemonsets/svclb-old-abcdef12" {
            if old_ds_deleted { resp = kube_api_http_resp("404 Not Found", "{}"); }
            else { resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSet\",\"metadata\":{\"name\":\"svclb-old-abcdef12\",\"namespace\":\"lb\",\"uid\":\"ds-old\",\"resourceVersion\":\"1\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"old\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"app\"},\"annotations\":{\"kense.io/service-uid\":\"abcdef12-dead\"}},\"spec\":{}}"); }
        } else if verb == "DELETE" && path == "/apis/apps/v1/namespaces/lb/daemonsets/svclb-old-abcdef12" {
            old_ds_deleted = true;
            resp = kube_api_http_resp("200 OK", "{\"kind\":\"Status\"}");
        } else if verb == "GET" && path == "/apis/apps/v1/namespaces/lb/daemonsets/svclb-web-abcdef12" {
            if web_ds_saved.len == 0 {
                resp = kube_api_http_resp("404 Not Found", "{}");
            } else if web_ds_drift {
                let at = find(web_ds_saved, "\"metadata\":{");
                let dr = str(web_ds_saved[..at + 12], "\"uid\":\"ds-web\",\"resourceVersion\":\"", web_ds_rv, "\",", web_ds_saved[at + 12..web_ds_saved.len - 2], ",\"priorityClassName\":\"stale\"}}");
                resp = kube_api_http_resp("200 OK", dr);
            } else {
                let at = find(web_ds_saved, "\"metadata\":{");
                let cur = str(web_ds_saved[..at + 12], "\"uid\":\"ds-web\",\"resourceVersion\":\"", web_ds_rv, "\",", web_ds_saved[at + 12..]);
                resp = kube_api_http_resp("200 OK", cur);
            }
        } else if verb == "POST" && path == "/apis/apps/v1/namespaces/lb/daemonsets" {
            web_ds_saved = str(body); web_ds_rv = 1;
            let at = find(web_ds_saved, "\"metadata\":{");
            let created = str(web_ds_saved[..at + 12], "\"uid\":\"ds-web\",\"resourceVersion\":\"1\",", web_ds_saved[at + 12..]);
            resp = kube_api_http_resp("201 Created", created);
        } else if verb == "PATCH" && path == "/apis/apps/v1/namespaces/lb/daemonsets/svclb-web-abcdef12" {
            web_ds_drift = false; web_ds_rv += 1;
            let at = find(web_ds_saved, "\"metadata\":{");
            let updated = str(web_ds_saved[..at + 12], "\"uid\":\"ds-web\",\"resourceVersion\":\"", web_ds_rv, "\",", web_ds_saved[at + 12..]);
            resp = kube_api_http_resp("200 OK", updated);
        } else if verb == "GET" && starts_with(path, "/apis/discovery.k8s.io/v1/namespaces/app/endpointslices") {
            resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSliceList\",\"metadata\":{\"resourceVersion\":\"5\"},\"items\":[{\"metadata\":{\"namespace\":\"app\",\"labels\":{\"kubernetes.io/service-name\":\"web\"}},\"endpoints\":[{\"conditions\":{\"ready\":true},\"nodeName\":\"n1\",\"targetRef\":{\"kind\":\"Pod\"}}]}]}");
        } else if verb == "GET" && starts_with(path, "/api/v1/namespaces/lb/pods") {
            resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"v1\",\"kind\":\"PodList\",\"metadata\":{\"resourceVersion\":\"5\"},\"items\":[{\"metadata\":{\"namespace\":\"lb\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"app\"}},\"spec\":{\"nodeName\":\"n1\"},\"status\":{\"podIP\":\"10.1.2.3\",\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\"}]}}]}");
        } else if verb == "GET" && starts_with(path, "/api/v1/nodes") {
            resp = kube_api_http_resp("200 OK", "{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"5\"},\"items\":[{\"metadata\":{\"name\":\"n1\",\"labels\":{\"svccontroller.k3s.cattle.io/enablelb\":\"true\"}},\"status\":{\"addresses\":[{\"type\":\"InternalIP\",\"address\":\"10.0.0.2\"}]}}]}");
        } else {
            resp = kube_api_http_resp("404 Not Found", "{}");
        }

        var hrec = str(""); assert(kube_crypto_tls::protect(srv_tx, 23, resp, hrec));
        let _ = kube_crypto_tls::write_all(peer, hrec);
        sleep_ms(10);
        net::close(peer);
        if path == "/__quit" { break; }
    }
}

fn extra_kube_api() {
    let CA_DER = "\x30\x82\x01\x8b\x30\x82\x01\x32\xa0\x03\x02\x01\x02\x02\x14\x41\xc3\xb9\xed\xe9\x94\xf0\xe9\x20\xdc\xf0\xd4\xc1\xe0\x69\x01\xb1\xaa\x16\xb5\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x1e\x17\x0d\x32\x36\x31\x32\x32\x30\x31\x33\x32\x38\x34\x38\x5a\x17\x0d\x33\x32\x30\x36\x31\x31\x31\x33\x32\x38\x34\x38\x5a\x30\x12\x31\x10\x30\x0e\x06\x03\x55\x04\x03\x0c\x07\x74\x65\x73\x74\x2d\x63\x61\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x1b\x24\x39\xab\x54\x79\x99\x11\x47\x6c\x2d\x44\x84\x5c\xc2\x7c\x23\x9f\x0f\x79\x39\x9b\xae\xe1\x2a\xe9\x22\x35\xc8\x9b\x36\x93\xc7\x40\x0d\xab\x3e\xb2\xfb\x3f\xcf\xbe\x9d\xd6\x9e\x55\x87\xcf\x83\x3b\xab\xec\xed\x63\x1d\xaf\x55\x48\xa8\x04\x92\xe4\xf1\x3d\xa3\x66\x30\x64\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x6c\x66\xdb\x2a\x82\xbb\xd5\x6a\x68\x85\x81\x90\xd9\x4d\x85\x1d\x56\x25\x73\x0d\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x69\xe7\x1f\x28\x42\x79\x43\x78\x03\x60\x80\x96\x71\x03\xd4\xf2\x29\xb7\x44\x9d\x29\x40\xb1\xc8\xbf\x03\xc8\x55\xc6\x0b\x81\x2b\x02\x20\x6d\x64\x93\xfc\x0d\xdf\x8b\xff\x45\x9f\xac\x36\x88\x11\x28\xc5\x10\x6c\xe1\xb7\xe1\xef\x80\x43\xb2\x0d\xc5\x86\x1a\x63\x3b\x7a";
    let example_key = "\x30\x77\x02\x01\x01\x04\x20\xc9\xaf\xa9\xd8\x45\xba\x75\x16\x6b\x5c\x21\x57\x67\xb1\xd6\x93\x4e\x50\xc3\xdb\x36\xe8\x9b\x12\x7b\x8a\x62\x2b\x12\x0f\x67\x21\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\xa1\x44\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99";
    let example_leaf = "\x30\x82\x01\x91\x30\x82\x01\x38\xa0\x03\x02\x01\x02\x02\x14\x1e\x18\x66\xe0\x21\x92\xad\x47\xdf\xe9\x6b\x18\x27\x18\x3d\x97\x14\x2c\x9b\xf7\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x54\x65\x73\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x32\x30\x33\x33\x5a\x17\x0d\x32\x37\x30\x31\x31\x31\x31\x36\x32\x30\x33\x33\x5a\x30\x1a\x31\x18\x30\x16\x06\x03\x55\x04\x03\x0c\x0f\x72\x66\x63\x36\x39\x37\x39\x2d\x66\x69\x78\x74\x75\x72\x65\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x60\xfe\xd4\xba\x25\x5a\x9d\x31\xc9\x61\xeb\x74\xc6\x35\x6d\x68\xc0\x49\xb8\x92\x3b\x61\xfa\x6c\xe6\x69\x62\x2e\x60\xf2\x9f\xb6\x79\x03\xfe\x10\x08\xb8\xbc\x99\xa4\x1a\xe9\xe9\x56\x28\xbc\x64\xf2\xf1\xb2\x0c\x2d\x7e\x9f\x51\x77\xa3\xc2\x94\xd4\x46\x22\x99\xa3\x67\x30\x65\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x1a\x95\x69\x57\x9b\xce\x32\x9a\x94\x2d\x07\x69\xc9\xc0\xb5\x64\x31\x56\x37\x10\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x4c\xd8\xf1\x5c\x30\x24\xa4\x59\x3c\x15\x8a\xd2\x1c\xbc\x8e\xd6\xc7\xdb\xc7\x3a\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x47\x00\x30\x44\x02\x20\x72\x7c\x16\xc5\x8a\x8b\x74\x99\x86\x39\x6c\x29\x9c\xca\xe3\xbb\x6e\x28\x20\x64\x5f\xe0\x17\x2a\xb7\xdf\x01\xe9\x68\x81\x6c\x9b\x02\x20\x38\x99\x3c\x6a\x20\x04\x3e\xa4\x4d\xce\xea\xb7\x12\xe3\x85\x52\xa6\x5d\x09\x06\xb1\x38\xbd\x0e\x02\xa2\x7b\xf5\x0f\x43\x74\x04";
    let mid_der = "\x30\x82\x01\x85\x30\x82\x01\x2b\xa0\x03\x02\x01\x02\x02\x14\x4e\x07\x61\x83\x6f\xfe\x4b\x4a\xf8\xbd\xce\x62\x51\x83\xe3\x7c\xea\xc0\x0d\x1e\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x39\x30\x39\x30\x37\x31\x36\x31\x30\x31\x32\x5a\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x55\xd0\x11\xf4\x93\xa2\x00\xd4\x58\x07\x7e\xcf\x01\x54\x81\xde\x1c\x7c\x4b\x0a\x31\xed\xdf\x44\x81\xc7\x3a\x3d\x76\x6e\x34\x0b\x28\x8d\x1c\xe0\xff\x2c\xf4\x8f\x63\xf5\xe5\xc5\xc4\xc9\x26\xcb\xbd\x46\x4e\xbd\xf8\xcd\x45\x56\xa0\xca\x7f\x7f\xb4\xd0\x10\xcd\xa3\x66\x30\x64\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\xc8\x23\x6a\x85\x3e\xb8\xea\x06\x66\x9b\xf7\x2e\xfd\x5a\x4f\xa3\x6d\xe7\x61\x29\x17\xdd\x04\x72\xe3\x1e\x37\x40\xa9\x07\xe3\x1f\x02\x20\x5f\x29\xd8\x5d\x3c\x7f\xc4\xf4\x40\x86\x60\xce\x51\xdb\x50\x40\x82\x68\xfa\xa0\xaa\xb4\xa0\x62\x2b\x2f\xbb\x37\xd4\x4b\x15\x75";
    let root1_der = "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x5b\xdb\x6d\x36\xa5\x91\x3b\x54\x14\xa8\x69\xf1\xb1\xe9\x0b\x60\x9d\xef\x03\xaa\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd9\xe2\x4c\xca\xdb\xf7\x7f\xca\xa6\xf8\x3b\xdb\xdf\xbd\xc6\x5d\xd2\x47\x6c\xa8\x73\x2c\x6c\xe8\x55\x48\x1d\x3a\xc0\x93\x9c\x35\x02\x21\x00\xb2\xea\x37\xc5\x86\x47\xaf\xed\x01\x0c\x74\x1d\x2d\xb7\x2e\x52\x25\x57\x6a\xf2\x26\x4a\x6b\xcc\xdc\xcb\xaf\x45\x61\x99\xd6\xae";

    // A. kube_diagnostic + kube_http_client lines 35, 47, 87
    assert(cloud_kube::kube_diagnostic(0) == "ok" && cloud_kube::kube_diagnostic(404) == "service refused");
    assert(cloud_kube::kube_diagnostic(-3) == "timeout" && cloud_kube::kube_diagnostic(-4) == "invalid resource or identity");
    assert(cloud_kube::kube_diagnostic(-5) == "pagination required" && cloud_kube::kube_diagnostic(-6) == "stale heartbeat");
    assert(cloud_kube::kube_diagnostic(-1) == "transport or request error");

    var hout = str("");
    let bad_listen = net::listen_tcp("127.0.0.1", 0); assert(bad_listen > 0);
    assert(kube_http_client::send(bad_listen, "localhost", "/", 1024, 200, hout) == -1);

    let l_eof = net::listen_tcp("127.0.0.1", 0); assert(l_eof > 0); defer net::close(l_eof);
    let c_eof = net::connect_tcp("127.0.0.1", net::local_port(l_eof), 1000);
    let p_eof = net::accept(l_eof, 1000); assert(c_eof > 0 && p_eof > 0);
    net::close(p_eof);
    assert(kube_http_client::send(c_eof, "localhost", "/", 1024, 500, hout) == -1);

    // Split chunked response (hits kube_http_client.k:87)
    let sp_probe = net::listen_tcp("127.0.0.1", 0); assert(sp_probe > 0); let sp_port = net::local_port(sp_probe); net::close(sp_probe);
    let sp_ch = proc_spawn_ex(str("k\0run\0tests/e2e.k\0--\0--kube-split\0", sp_port, "\0\0"), "", "", true, "", false, true); assert(sp_ch > 0);
    var sp_rdy = str("");
    for tk in 200 { if (proc_poll(sp_ch, 20) & 2) != 0 { let rn = proc_read_err(sp_ch, sp_rdy, 64); if rn > 0 && find(sp_rdy, "READY") >= 0 { break; } } }
    let c_sp = net::connect_tcp("127.0.0.1", sp_port, 2000); assert(c_sp > 0);
    hout.clear();
    assert(kube_http_client::send(c_sp, "localhost", "/", 1024, 2000, hout) == 200 && hout[..] == "a");
    proc_wait(sp_ch); proc_close(sp_ch);

    // Plaintext pulse hitting dial_node secure=false
    var n_plain = cloud_kube::Node { "worker", "m1", .. };
    assert(cloud_kube::pulse("127.0.0.1", net::local_port(l_eof), 30, 5000000, 40, 1, n_plain) == -3);
    assert(cloud_kube::node_mtls(-1, "localhost", "read-node", 0, 0, 100, CA_DER, example_leaf, example_key, 20270101000000, n_plain) == -1);
    let c_badt = net::connect_tcp("127.0.0.1", net::local_port(l_eof), 1000);
    assert(cloud_kube::node_mtls(c_badt, "localhost", "read-node", 0, 0, 100, "", example_leaf, example_key, 20270101000000, n_plain) == -7);

    // B. Start stateful mTLS mock Kubernetes API + K3s Supervisor server
    let api_probe = net::listen_tcp("127.0.0.1", 0); assert(api_probe > 0); let api_port = net::local_port(api_probe); net::close(api_probe);
    let api_ch = proc_spawn_ex(str("k\0run\0tests/e2e.k\0--\0--kube-api\0", api_port, "\0\0"), "", "", true, "", false, true); assert(api_ch > 0);
    var api_rdy = str("");
    for tk in 200 { if (proc_poll(api_ch, 20) & 2) != 0 { let rn = proc_read_err(api_ch, api_rdy, 64); if rn > 0 && find(api_rdy, "READY") >= 0 { break; } } }

    // kube_crypto_tls.k:468 (server_path fail on wrong host)
    let fd_wh = net::connect_tcp("127.0.0.1", api_port, 2000); assert(fd_wh > 0);
    var ch_wh = kube_crypto_tls::Channel { .. };
    assert(!kube_crypto_tls::handshake(fd_wh, "wrong.host", CA_DER, 20270101000000, ch_wh));
    net::close(fd_wh);

    // Node & Lease lifecycle via pulse_mtls (register -> status -> create-lease, then read -> status -> renew, then 409)
    var n1 = cloud_kube::Node { "worker", "m1", .. };
    assert(cloud_kube::pulse_mtls("127.0.0.1", api_port, 2000, 5000000, 40, 1, "localhost", CA_DER, example_leaf, example_key, 20270101000000, n1) == 0);
    assert(n1.uid[..] == "nu1" && n1.lease[..] == "lu1" && n1.ready == 1 && n1.heartbeat == 5000000);
    assert(cloud_kube::pulse_mtls("127.0.0.1", api_port, 2000, 10000000, 40, 1, "localhost", CA_DER, example_leaf, example_key, 20270101000000, n1) == 0);
    assert(n1.heartbeat == 10000000 && n1.renewed == 10000000);
    var n_conf = cloud_kube::Node { "conflict", "m1", .. };
    assert(cloud_kube::pulse_mtls("127.0.0.1", api_port, 2000, 5000000, 40, 1, "localhost", CA_DER, example_leaf, example_key, 20270101000000, n_conf) == 409);

    // Join supervisor (bearer + basic + mtls + 2-cert pinned_ca) + agent_get + agent_control + node_feed
    var ca_b64 = str(""); base64::encode(ca_b64, CA_DER);
    let ca_pem = str("-----BEGIN CERTIFICATE-----\n", ca_b64, "\n-----END CERTIFICATE-----\n");
    let ca_pin = kube_digest_sha2::sha256_hex(ca_pem);
    let csr_pem = "\x30\x81\xba\x30\x62\x02\x01\x00\x30\x00\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x3f\x40\x44\xd7\x8f\x34\x64\x92\x47\x4a\xb1\xcf\x5f\x0a\x1f\x65\x41\x53\x54\xac\xb8\x76\xdc\xfa\x42\x0f\xba\x14\xf6\x29\xa1\xde\xe2\xb3\x65\x25\x18\xb7\xa5\xf2\x15\x53\x47\x77\xbd\x24\xd7\x87\xf6\x41\xc1\x9d\x4e\x91\xdc\xaa\xeb\xcb\x27\x90\xdf\xb3\x3b\xc2\xa0\x00\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\x8d\x2c\xf0\xfb\xb4\xf5\x25\xbf\x2b\xb3\xb9\xe1\xef\x21\xca\x37\xc1\x25\xe4\x3d\x2f\x9c\x33\x87\x8a\x9f\x84\x9f\x12\x5e\x0f\xd5\x02\x20\x42\x21\x41\xbd\x83\x6a\x35\x84\xea\x7a\xa4\xd2\xe5\x07\xa5\xac\x26\x71\x1d\xb2\xa7\x5e\x9f\x8f\x5b\xd0\x8a\xfe\x01\xe6\xae\x12";
    let npass = "0123456789abcdef0123456789abcdef";
    var tr1 = str(""); var pem1 = str("");
    let tok_bearer = str("K10", ca_pin, "::abcdef.0123456789abcdef");
    assert(cloud_kube::join_supervisor("127.0.0.1", "localhost", api_port, 2000, 20270101000000, "worker", "10.0.0.1", npass, tok_bearer, csr_pem, tr1, pem1) == 0);
    assert(tr1[..] == CA_DER && starts_with(pem1, "-----BEGIN CERTIFICATE-----"));
    var tr2 = str(""); var pem2 = str("");
    let tok_basic = str("K10", ca_pin, "::node:supersecretpass");
    assert(cloud_kube::join_supervisor("127.0.0.1", "localhost", api_port, 2000, 20270101000000, "worker", "10.0.0.1", npass, tok_basic, csr_pem, tr2, pem2) == 0);
    let fd_sm = net::connect_tcp("127.0.0.1", api_port, 2000); assert(fd_sm > 0);
    var pem3 = str("");
    assert(cloud_kube::supervisor_post(fd_sm, "localhost", api_port, 2000, CA_DER, 20270101000000, "worker", "10.0.0.1", npass, "mtls", "", example_leaf, example_key, csr_pem, pem3) == 0);

    var mid_b64 = str(""); base64::encode(mid_b64, mid_der);
    var r1_b64 = str(""); base64::encode(r1_b64, root1_der);
    let chain_pem = str("-----BEGIN CERTIFICATE-----\n", mid_b64, "\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n", r1_b64, "\n-----END CERTIFICATE-----\n");
    var r1_out = str("");
    assert(cloud_kube::pinned_ca(chain_pem, kube_digest_sha2::sha256_hex(root1_der), 20270101000000, r1_out) && r1_out[..] == root1_der);

    var ac_raw = str("");
    assert(cloud_kube::agent_get("127.0.0.1", "localhost", api_port, 2000, 20270101000000, CA_DER, "bearer", "abcdef.0123456789abcdef", "config", ac_raw) == 0);
    var ac = cloud_kube::AgentControl { .. };
    assert(cloud_kube::agent_control(ac_raw, ac) && ac.first_port == 30000 && ac.last_port == 32767 && find(ac.dns, "fd00::10") > 0);
    assert(!cloud_kube::agent_control("{\"HTTPSPort\":6443,\"SupervisorPort\":6443,\"ClusterDomain\":\"cluster.local\",\"ClusterDNS\":\"10.43.0.10\",\"ClusterIPRange\":{\"IP\":\"10.42.0.0\",\"Mask\":\"//8AAA==\"},\"ServiceIPRange\":{\"IP\":\"10.43.0.0\",\"Mask\":\"//8AAA==\"},\"DisableNPC\":false}", ac));
    var cca_raw = str("");
    assert(cloud_kube::agent_get("127.0.0.1", "localhost", api_port, 2000, 20270101000000, CA_DER, "basic", "supersecretpass", "client-ca.crt", cca_raw) == 0);

    let nid = cloud_kube::NodeIdentity { example_leaf, example_key, 1 };
    let fd_nf = net::connect_tcp("127.0.0.1", api_port, 2000); assert(fd_nf > 0);
    var nf_body = str("");
    assert(cloud_kube::node_feed(fd_nf, "localhost", 2000, CA_DER, 20270101000000, nid, "", 0, nf_body) == 200 && nf_body.len > 0);

    // ServiceLB live reconcile + run_lb + drifted PATCH + only filter + failure path
    var lb_last = cloud_kube::LBRound { .. };
    assert(cloud_kube::run_lb("127.0.0.1", api_port, "localhost", 2000, CA_DER, nid, "app", "lb", "example.invalid/lb:v1", false, 50, 2, lb_last) == 0);
    assert(lb_last.services == 1);

    // Trigger drift on web DaemonSet and reconcile with only="web" (hits PATCH in sync_daemon + ds_request)
    let fd_dr = net::connect_tcp("127.0.0.1", api_port, 2000); assert(fd_dr > 0);
    var dr_out = str("");
    assert(kube_http_client::exchange(fd_dr, "localhost", "GET", "/__drift", "", "", 1024, 2000, dr_out, true, CA_DER, example_leaf, example_key, 20270101000000) == 200);
    var lb_only = cloud_kube::LBRound { .. };
    assert(cloud_kube::lb_reconcile("127.0.0.1", api_port, "localhost", 2000, CA_DER, 20270101000000, nid, "app", "lb", "example.invalid/lb:v1", false, "web", lb_only) == 0 && lb_only.deployments == 1);

    // Failure path in run_lb / lb_failure
    var lb_fail = cloud_kube::LBRound { .. };
    assert(cloud_kube::run_lb("127.0.0.1", 1, "localhost", 100, CA_DER, nid, "app", "lb", "example.invalid/lb:v1", false, 50, 1, lb_fail) < 0 && lb_fail.failures == 1);

    // Quit mock API server cleanly
    let fd_q = net::connect_tcp("127.0.0.1", api_port, 2000); assert(fd_q > 0);
    var q_out = str("");
    assert(kube_http_client::exchange(fd_q, "localhost", "GET", "/__quit", "", "", 1024, 2000, q_out, true, CA_DER, example_leaf, example_key, 20270101000000) == 200);
    proc_wait(api_ch); proc_close(api_ch);

    // C. Remaining unit tests for cloud_kube.k
    // control_versions & stage_agreement continue-token rejection
    var vr = cloud_kube::VersionReport { .. };
    assert(cloud_kube::control_versions("{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"1\",\"continue\":\"next\"},\"items\":[]}", vr) == -4);
    assert(cloud_kube::stage_agreement("{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"1\",\"continue\":\"next\"},\"items\":[]}", "n1", "start-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == -4);

    // instance_plan (non-uninit taint, hostname carry-over, provided-node-ip, patch gen, same_addresses true & false) + bound_cloud_plan provided-node-ip
    let ip_snap = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n1\",\"uid\":\"u1\",\"resourceVersion\":\"1\",\"annotations\":{\"k3s.io/internal-ip\":\"10.0.0.1\",\"alpha.kubernetes.io/provided-node-ip\":\"10.0.0.1\"}},\"spec\":{\"taints\":[{\"key\":\"other\",\"effect\":\"NoSchedule\"}]},\"status\":{\"addresses\":[{\"type\":\"Hostname\",\"address\":\"host1\"}]}}";
    var ip_patch = str(""); var ip_exp = cloud_kube::Instance { .. };
    assert(cloud_kube::instance_plan("n1", ip_snap, ip_patch, ip_exp) == 0 && ip_patch.len > 0);
    let ip_same = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n1\",\"uid\":\"u1\",\"resourceVersion\":\"2\",\"annotations\":{\"k3s.io/internal-ip\":\"10.0.0.1\",\"k3s.io/hostname\":\"host1\"}},\"status\":{\"addresses\":[{\"type\":\"InternalIP\",\"address\":\"10.0.0.1\"},{\"type\":\"Hostname\",\"address\":\"host1\"}]}}";
    assert(cloud_kube::instance_plan("n1", ip_same, ip_patch, ip_exp) == 0 && ip_patch.len == 0);
    let ip_diff = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n1\",\"uid\":\"u1\",\"resourceVersion\":\"2\",\"annotations\":{\"k3s.io/internal-ip\":\"10.0.0.1\",\"k3s.io/hostname\":\"host1\"}},\"status\":{\"addresses\":[{\"type\":\"InternalIP\",\"address\":\"10.0.0.2\"},{\"type\":\"Hostname\",\"address\":\"host1\"}]}}";
    assert(cloud_kube::instance_plan("n1", ip_diff, ip_patch, ip_exp) == 0 && ip_patch.len > 0);
    let cp_prov = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n1\",\"uid\":\"u1\",\"resourceVersion\":\"1\",\"annotations\":{\"k3s.io/internal-ip\":\"10.0.0.1\",\"alpha.kubernetes.io/provided-node-ip\":\"10.0.0.1\"}},\"spec\":{\"taints\":[{\"key\":\"node.cloudprovider.kubernetes.io/uninitialized\",\"effect\":\"NoSchedule\"}]}}";
    var cp_out = str(""); var cp_plan = cloud_kube::CloudPlan { .. };
    assert(cloud_kube::bound_cloud_plan("n1", cp_prov, "u1", cp_out, cp_plan) == 0 && cp_out.len > 0);

    // ds_ranges (spec array + annotation), ds_tolerations, ds_equal (all JSON types + depth), lb_kind + lb_event stream 4
    let svc_sr1 = "{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"default\",\"uid\":\"abcdef12-1234\",\"resourceVersion\":\"1\"},\"spec\":{\"type\":\"LoadBalancer\",\"ipFamilies\":[\"IPv4\"],\"clusterIPs\":[\"10.0.0.5\"],\"loadBalancerSourceRanges\":[\"10.1.2.3/24\"],\"ports\":[{\"protocol\":\"TCP\",\"port\":80}]}}";
    var ds_doc = str("");
    assert(cloud_kube::ds_manifest("default", "web", "kube-system", svc_sr1, false, "example.invalid/lb:v1", ds_doc) == 0 && find(ds_doc, "10.1.2.0/24") > 0);
    let svc_sr2 = "{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"default\",\"uid\":\"abcdef12-1234\",\"resourceVersion\":\"1\",\"annotations\":{\"service.beta.kubernetes.io/load-balancer-source-ranges\":\"10.1.0.0/16,10.2.0.0/16\"}},\"spec\":{\"type\":\"LoadBalancer\",\"ipFamilies\":[\"IPv4\"],\"clusterIPs\":[\"10.0.0.5\"],\"ports\":[{\"protocol\":\"TCP\",\"port\":80}]}}";
    assert(cloud_kube::ds_manifest("default", "web", "kube-system", svc_sr2, false, "example.invalid/lb:v1", ds_doc) == 0 && find(ds_doc, "10.1.0.0/16,10.2.0.0/16") > 0);

    var tol_out = str("");
    assert(cloud_kube::ds_tolerations("- key: k\n  value: v\n  operator: Equal\n  effect: NoExecute\n  tolerationSeconds: 30\n- operator: Exists\n", tol_out) && find(tol_out, "tolerationSeconds") > 0);
    assert(!cloud_kube::ds_tolerations("", tol_out) && !cloud_kube::ds_tolerations("- key: k\n  value: v\n  operator: Exists\n", tol_out));
    assert(!cloud_kube::ds_tolerations("- key: k\n  effect: NoSchedule\n  tolerationSeconds: 10\n", tol_out));

    var jn1: json::Node[>..] = []; var js1 = str(""); let jr1, je1 = json::parse("{\"nodeSelector\":{\"a\":\"1\"},\"b\":true,\"n\":1,\"arr\":[1,2],\"x\":null}", jn1, js1); assert(je1.len == 0);
    var jn2: json::Node[>..] = []; var js2 = str(""); let jr2, je2 = json::parse("{\"nodeSelector\":{\"a\":\"1\",\"c\":\"2\"},\"b\":true,\"n\":1,\"arr\":[1],\"x\":null}", jn2, js2); assert(je2.len == 0);
    assert(!cloud_kube::ds_equal(jr1, jr2, 0));
    assert(!cloud_kube::ds_equal(jr1, jr1, 33));
    assert(!cloud_kube::ds_equal(json::member(jr1, "x"), json::member(jr2, "x"), 0));
    assert(!cloud_kube::ds_equal(json::member(jr1, "arr"), json::member(jr2, "arr"), 0));
    assert(!cloud_kube::ds_equal(json::member(jr1, "nodeSelector"), json::member(jr2, "nodeSelector"), 0));

    assert(cloud_kube::lb_kind(4) == "Node" && cloud_kube::lb_kind(99).len == 0);
    var lq = cloud_kube::LBQueue { versions: [1; 5], reload: false, .. };
    let node_ev = "{\"type\":\"MODIFIED\",\"object\":{\"kind\":\"Node\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"n1\",\"uid\":\"u1\",\"resourceVersion\":\"5\"}}}";
    assert(cloud_kube::lb_event(lq, 4, "app", "lb", node_ev) == 0 && lq.reload);

    // Group D: addon_kinds, addon_map_data, snapshot_*, s3_parse_secret, ca_cm, bootstrap_secret_decode, dyn_*
    assert(cloud_kube::addon_kinds("apps/v1, Kind=Deployment;/v1, Kind=Service"));
    assert(cloud_kube::addon_map_data("a", "{\"kind\":\"ConfigMap\",\"apiVersion\":\"v1\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"a\"},\"data\":{\"k1\":\"v1\",\"k2\":\"v2\"}}") == "{\"k1\":\"v1\",\"k2\":\"v2\"}");

    var sf_fail = cloud_kube::SnapshotFile { node: "node.lab", file: "fail.db", location: "", created: 100, size: 0, ready: false, message: "disk full", .. };
    assert(cloud_kube::snapshot_name(sf_fail).len > 0 && find(cloud_kube::snapshot_status(sf_fail), "disk full") > 0);
    var sf_bad = sf_fail; sf_bad.ready = true;
    assert(cloud_kube::snapshot_name(sf_bad).len == 0);
    var bad_ds = cloud_kube::DaemonState { .. };
    assert(cloud_kube::ds_inspect("app", "web", "lb", "abcdef12-live", "", "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSet\",\"metadata\":{\"name\":\"svclb-web-abcdef12\",\"namespace\":\"lb\",\"uid\":\"d1\",\"resourceVersion\":\"1\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"wrong\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"app\"},\"annotations\":{\"kense.io/service-uid\":\"abcdef12-live\"}},\"spec\":{}}", bad_ds) == -15);
    var bad_ch = false;
    assert(cloud_kube::sync_daemon("127.0.0.1", 1, "localhost", 100, CA_DER, 20270101000000, nid, "app", "old", "lb", "img", "abcdef12-dead", bad_ch) < 0);
    var sf_s3 = cloud_kube::SnapshotFile { node: "node.lab", file: "ok.db", location: "s3://myb/pre/ok.db", bucket: "myb", prefix: "pre", created: 100, size: 5, ready: true, .. };
    let sdoc = cloud_kube::snapshot_document(sf_s3, "{\"k\":\"v\"}");
    assert(find(sdoc, "\"metadata\":{\"k\":\"v\"}") > 0 && find(sdoc, "\"bucket\":\"myb\"") > 0);

    var dbase = str(""); assert(temp_dir(dbase));
    let sroot = str(dbase, "/snapwalk-", clock_ns());
    let ssub = str(sroot, "/sub");
    let smeta = str(sroot, "/.metadata");
    assert(make_dir(sroot) && make_dir(ssub) && make_dir(smeta));
    let sf1 = str(sroot, "/snap-101");
    let sf2 = str(ssub, "/snap-102");
    let sf2m = str(smeta, "/snap-102");
    assert(write_file_atomic(sf1, "abc") && write_file_atomic(sf2, "def") && write_file_atomic(sf2m, "{\"note\":\"ok\"}"));
    var srows: cloud_kube::DiskSnapshot[>..] = [];
    assert(cloud_kube::snapshot_scan(sroot, "node", srows) == 0 && srows.len == 2);
    assert(delete_file(sf2m) && delete_dir(smeta));
    assert(write_file_atomic(smeta, "not-a-dir"));
    var ex_out = str("");
    assert(!cloud_kube::snapshot_extra(sf2, ex_out));
    assert(cloud_kube::snapshot_scan(sroot, "node", srows) < 0);
    assert(delete_file(smeta) && delete_file(sf2) && delete_file(sf1) && delete_dir(ssub) && delete_dir(sroot));

    let sec_full = "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"etcd-s3\"},\"data\":{\"etcd-s3-bucket\":\"azNzLXNuYXBz\",\"etcd-s3-bucket-lookup-type\":\"UEFUSA==\",\"etcd-s3-secret-key\":\"czNjcmV0IQ==\",\"etcd-s3-proxy\":\"aHR0cDovLzEyNy4wLjAuMTo4MDgw\",\"etcd-s3-insecure\":\"dHJ1ZQ==\",\"etcd-s3-skip-ssl-verify\":\"ZmFsc2U=\"}}";
    var scfg = cloud_kube::SnapshotS3Config { .. };
    assert(cloud_kube::snapshot_s3_parse_secret("etcd-s3", sec_full, scfg) && scfg.bucket_lookup[..] == "path" && scfg.insecure && !scfg.skip_ssl);
    let sec_badb = "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"etcd-s3\"},\"data\":{\"etcd-s3-bucket\":\"azNzLXNuYXBz\",\"etcd-s3-insecure\":\"bWF5YmU=\"}}";
    assert(!cloud_kube::snapshot_s3_parse_secret("etcd-s3", sec_badb, scfg));
    let cm_data = "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"s3-ca\"},\"data\":{\"ca.pem\":\"CERTDATA\"}}";
    assert(cloud_kube::snapshot_s3_append_ca_cm("s3-ca", cm_data, scfg) && scfg.ca_bundle[..] == "CERTDATA");

    let bt_exp = "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"bootstrap.kubernetes.io/token\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"bootstrap-token-a1b2c3\",\"uid\":\"u1\",\"resourceVersion\":\"9\"},\"data\":{\"token-id\":\"YTFiMmMz\",\"token-secret\":\"MDEyMzQ1Njc4OWFiY2RlZg==\",\"expiration\":\"MjAyNy0wMS0wMVQwMDowMDowMFo=\"}}";
    var bt_dec = cloud_kube::BootstrapToken { .. };
    assert(cloud_kube::bootstrap_secret_decode(bt_exp, bt_dec) && bt_dec.expires > 0);

    var dcur = cloud_kube::DynCertSecret {
        ns:          "kube-system", name: "k3s-serving", uid: "u1", revision: "10",
        fingerprint: "SHA1=A9993E364706816ABA3E25717850C26C9CD0D89D", is_static: false, sans: "localhost\nstale.example.com",
    };
    var dm = str("");
    assert(cloud_kube::dyn_plan_action(true, dcur, "localhost", "localhost", false, true, 10, false, dm) == 2 && dm[..] == "localhost");
    dcur.sans = "localhost"; dm.clear();
    assert(cloud_kube::dyn_plan_action(true, dcur, "localhost", "", false, false, 10, false, dm) == 0);
    dcur.is_static = true;
    let sdoc_st = cloud_kube::dyn_secret_doc(dcur, "CERTPEM", "KEYPEM");
    assert(find(sdoc_st, "listener.cattle.io/static") > 0);
}
