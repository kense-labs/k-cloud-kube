import std;
import net;
import cloud_kube from "..";
fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    var k = 0;
    for n in 35 {
        for duplicate in [false, true] {
            var doc = str("{\"items\":[");
            for j in n { if j > 0 { doc.push(','); } format(doc, "{\"metadata\":{\"name\":\"p", if duplicate { 0 } else { j }, "\"}}"); }
            doc.append("]}");
            for code in [200, 403, 500] {
                var out = cloud_kube::Snapshot { version: "old", count: 9, .. };
                let rc = cloud_kube::decode(code, doc, out); let expected = code == 200 && n <= 32 && (!duplicate || n < 2);
                law(k, expected, rc == 0, if expected { out.count == n } else { out.count == 9 && out.version[..] == "old" }); k += 1;
            }
        }
    }
    for i in 384 { lease_case(i); }
    for i in 384 { node_case(i); }
    let listener = net::listen_tcp("127.0.0.1", 0); assert(listener > 0);
    defer net::close(listener);
    for i in 32 { transport_case(listener, i); }
}
fn lease_case(i: i64) {
    let fault = i % 16; let op = i / 16 % 3; let status = i / 48 % 4; let late = i >= 192;
    let ops = ["create-lease", "read-lease", "renew"];
    let codes = [201, 200, 409, 403];
    let stamp = if late { "1970-01-01T00:00:01.000000Z" } else { "1970-01-01T00:00:03.000001Z" };
    var n = cloud_kube::Node { "x", "m", "u", "v", .. };
    if op != 0 { n.lease = "l"; n.revision = "a"; n.renewed = 2000000; n.duration = 60; }
    let old = n;
    var body = str("{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"", if fault == 1 { "Node" } else { "Lease" }, "\",\"metadata\":{\"name\":\"", if fault == 2 { "y" } else { "x" }, "\",\"namespace\":\"", if fault == 3 { "wrong" } else { "kube-node-lease" }, "\",\"uid\":\"", if fault == 4 { "other" } else { "l" }, "\",\"resourceVersion\":\"", if fault == 5 { "" } else { "b" }, "\",");
    if fault == 6 { body.append("\"deletionTimestamp\":\"now\","); }
    body.append(str("\"ownerReferences\":[{\"apiVersion\":\"v1\",\"kind\":\"", if fault == 7 { "Pod" } else { "Node" }, "\",\"name\":\"", if fault == 8 { "other" } else { "x" }, "\",\"uid\":\"", if fault == 9 { "z" } else { "u" }, "\"}", if fault == 10 { ",{}" } else { "" }, "]},\"spec\":{\"holderIdentity\":\"", if fault == 11 { "y" } else { "x" }, "\",\"leaseDurationSeconds\":", if fault == 12 { 0 } else { 40 }, ",\"renewTime\":\"", if fault == 13 { "invalid" } else { stamp }, "\""));
    if fault == 14 { body.append(",\"holderIdentity\":\"x\""); }
    body.append("}}"); if fault == 15 { body.pop(); }
    let rc = cloud_kube::accept_node(ops[op], codes[status], body, 3000001, 40, n);
    let expected = !late && status == (if op == 0 { 0 } else { 1 }) && (fault == 0 || (fault == 4 && op == 0));
    let unchanged = n.uid[..] == "u" && n.version[..] == "v" && n.name[..] == "x" && n.machine[..] == "m";
    let post = if expected { n.revision[..] == "b" && n.renewed == 3000001 && n.duration == 40 && n.lease[..] == (if fault == 4 { "other" } else { "l" }) } else { n.lease[..] == old.lease[..] && n.revision[..] == old.revision[..] && n.renewed == old.renewed && n.duration == old.duration };
    law(210 + i, expected, rc == 0, post && unchanged && (status < 2 || rc == codes[status]));
}
fn node_case(i: i64) {
    let fault = i % 16; let op = i / 16 % 3; let status = i / 48 % 4; let same = i >= 192;
    let ops = ["register", "read-node", "status"]; let codes = [201, 200, 409, 500];
    var n = cloud_kube::Node { "x", "m", .. };
    if op != 0 { n.uid = "u"; n.version = "a"; n.ready = if same { 1 } else { 2 }; n.heartbeat = 2000000; n.transition = 1000000; n.lease = "l"; }
    let old = n;
    var body = str("{\"apiVersion\":\"", if fault == 1 { "v2" } else { "v1" }, "\",\"kind\":\"Node\",\"metadata\":{\"name\":\"", if fault == 2 { "y" } else { "x" }, "\",\"uid\":\"", if fault == 3 { "other" } else { "u" }, "\",\"resourceVersion\":\"", if fault == 4 { "" } else { "b" }, "\",\"annotations\":{\"kense.io/machine-id\":\"", if fault == 5 { "other" } else { "m" }, "\"}");
    if fault == 6 { body.append(",\"uid\":\"u\""); }
    if fault == 7 { body.append(",\"deletionTimestamp\":\"today\""); }
    if fault == 8 { body.append(",\"namespace\":\"n\""); }
    body.append("},\"status\":{\"conditions\":[");
    if fault != 9 {
        body.append(str("{\"type\":\"Ready\",\"status\":\"", if fault == 10 { "wrong" } else { "True" }, "\",\"lastHeartbeatTime\":\"", if fault == 11 { "bad" } else { "1970-01-01T00:00:03Z" }, "\",\"lastTransitionTime\":\"", if fault == 12 { "bad" } else if same { "1970-01-01T00:00:01Z" } else { "1970-01-01T00:00:03Z" }, "\"}"));
        if fault == 13 { body.append(",{\"type\":\"Ready\"}"); }
        if fault == 14 { body.append(",{\"type\":\"DiskPressure\"}"); }
    }
    body.append("]}}"); if fault == 15 { body.pop(); }
    let rc = cloud_kube::accept_node(ops[op], codes[status], body, 3000000, 1, n);
    let expected = status == (if op == 0 { 0 } else { 1 }) && (fault == 0 || fault == 14 || (op == 0 && (fault == 3 || fault == 9)));
    let post = if expected { n.version[..] == "b" && n.uid[..] == (if fault == 3 { "other" } else { "u" }) && n.ready == (if fault == 9 { 0 } else { 1 }) && n.heartbeat == (if fault == 9 { 0 } else { 3000000 }) && n.transition == (if fault == 9 { 0 } else if same { 1000000 } else { 3000000 }) } else { n.version[..] == old.version[..] && n.uid[..] == old.uid[..] && n.ready == old.ready && n.heartbeat == old.heartbeat && n.transition == old.transition };
    law(594 + i, expected, rc == 0, post && n.lease[..] == old.lease[..] && (status < 2 || rc == codes[status]));
}
fn transport_case(listener: i64, i: i64) {
    var n = cloud_kube::Node { "worker", "machine", "uid", "old", .. };
    n.lease = "lease"; n.revision = "before"; n.renewed = 2000000;
    let fd = net::connect_tcp("127.0.0.1", net::local_port(listener), 1000);
    let peer = net::accept(listener, 1000);
    assert(fd > 0 && peer > 0 && net::set_timeout(peer, 1000, 1000));
    defer net::close(peer);
    assert(net::write_all(peer, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"));
    let trust: u8[32] = [1; 32];
    let seed:  u8[32] = [2; 32];
    let size = if (i & 1) == 0 { 32 } else { 31 };
    let length = if (i & 2) == 0 { 32 } else { 31 };
    let leaf = if (i & 4) == 0 { "fixture" } else { "" };
    let host = if (i & 8) == 0 { "localhost" } else { "bad/name" };
    let op = if (i & 16) == 0 { "read-node" } else { "renew" };
    let rc = cloud_kube::node_mtls(fd, host, op, 3000000, 40, 1000, trust[..size], leaf, seed[..length], 20260101000000, n);
    var seen = str("");
    let got = net::read(peer, seen, 4096);
    let sent = got > 0;
    let envelope = !sent || (seen.len >= 6 && seen[0] == 22 && seen[5] == 1);
    law(978 + i, i % 16 == 0, sent, rc == -7 && envelope && n.uid[..] == "uid" && n.version[..] == "old" && n.lease[..] == "lease" && n.revision[..] == "before" && n.renewed == 2000000);
}
