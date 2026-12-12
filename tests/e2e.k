import os;
import std;
import cloud_kube from "..";
import net;
fn main() {
    node_checks();
    journal_checks();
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
