import os;
import std;
import cloud_kube from "..";
import net;
fn main() {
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
    print("E2E OK");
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
