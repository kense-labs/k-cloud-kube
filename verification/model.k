import base64;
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
    anchor_cases();
    rotation_cases();
    recovery_cases();
    supervisor_cases();
    join_cases();
    feed_cases();
    resume_cases();
    addon_cases();
    snapshot_cases();
    disk_cases();
    s3_snapshot_cases();
    bootstrap_cases();
    dynamiclistener_cases();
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

fn anchor_cases() {
    let root1 = "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x5b\xdb\x6d\x36\xa5\x91\x3b\x54\x14\xa8\x69\xf1\xb1\xe9\x0b\x60\x9d\xef\x03\xaa\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd9\xe2\x4c\xca\xdb\xf7\x7f\xca\xa6\xf8\x3b\xdb\xdf\xbd\xc6\x5d\xd2\x47\x6c\xa8\x73\x2c\x6c\xe8\x55\x48\x1d\x3a\xc0\x93\x9c\x35\x02\x21\x00\xb2\xea\x37\xc5\x86\x47\xaf\xed\x01\x0c\x74\x1d\x2d\xb7\x2e\x52\x25\x57\x6a\xf2\x26\x4a\x6b\xcc\xdc\xcb\xaf\x45\x61\x99\xd6\xae";
    let mid = "\x30\x82\x01\x85\x30\x82\x01\x2b\xa0\x03\x02\x01\x02\x02\x14\x4e\x07\x61\x83\x6f\xfe\x4b\x4a\xf8\xbd\xce\x62\x51\x83\xe3\x7c\xea\xc0\x0d\x1e\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x39\x30\x39\x30\x37\x31\x36\x31\x30\x31\x32\x5a\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x55\xd0\x11\xf4\x93\xa2\x00\xd4\x58\x07\x7e\xcf\x01\x54\x81\xde\x1c\x7c\x4b\x0a\x31\xed\xdf\x44\x81\xc7\x3a\x3d\x76\x6e\x34\x0b\x28\x8d\x1c\xe0\xff\x2c\xf4\x8f\x63\xf5\xe5\xc5\xc4\xc9\x26\xcb\xbd\x46\x4e\xbd\xf8\xcd\x45\x56\xa0\xca\x7f\x7f\xb4\xd0\x10\xcd\xa3\x66\x30\x64\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\xc8\x23\x6a\x85\x3e\xb8\xea\x06\x66\x9b\xf7\x2e\xfd\x5a\x4f\xa3\x6d\xe7\x61\x29\x17\xdd\x04\x72\xe3\x1e\x37\x40\xa9\x07\xe3\x1f\x02\x20\x5f\x29\xd8\x5d\x3c\x7f\xc4\xf4\x40\x86\x60\xce\x51\xdb\x50\x40\x82\x68\xfa\xa0\xaa\xb4\xa0\x62\x2b\x2f\xbb\x37\xd4\x4b\x15\x75";
    let leaf = "\x30\x82\x01\xe2\x30\x82\x01\x88\xa0\x03\x02\x01\x02\x02\x14\x18\xd8\x81\x1d\x64\xaa\xce\x76\xb0\x66\x8d\x30\x2e\x88\x7a\x80\x0d\x66\x28\xe9\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03\x6d\x69\x64\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x32\x37\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x6c\x65\x61\x66\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xae\xb3\x82\xaa\x32\xb4\xc6\x30\x22\x2b\x95\xa6\xbd\x9c\x87\xfc\xc4\x0c\x69\x66\xbe\x53\xde\xd1\x2c\xb5\xa9\x99\x76\x50\xcb\xe5\xcf\x9b\x72\xd2\xc6\xe4\x0d\x69\xed\x05\xb6\xa5\x4a\x9c\x08\x54\x46\x67\x4a\xde\x7d\x64\x7c\xec\xfa\xc9\xdd\xc9\xa5\xf8\xd5\x82\xa3\x81\xc2\x30\x81\xbf\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x05\xa0\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x30\x4a\x06\x03\x55\x1d\x11\x04\x43\x30\x41\x82\x09\x6c\x6f\x63\x61\x6c\x68\x6f\x73\x74\x82\x16\x6b\x75\x62\x65\x72\x6e\x65\x74\x65\x73\x2e\x64\x65\x66\x61\x75\x6c\x74\x2e\x73\x76\x63\x87\x04\x7f\x00\x00\x01\x87\x04\x0a\x2b\x00\x01\x87\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x62\x60\x29\xfa\x14\xd8\xf5\x10\x89\x29\xbe\xed\xd0\xe0\xbb\xef\x73\x33\x2b\x9c\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14\x23\x22\x43\x3f\xf7\x5b\x0b\x24\x46\x88\x60\x2d\x58\x8a\x5c\x59\xe0\x7d\x38\x59\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x48\x00\x30\x45\x02\x21\x00\x9a\x00\x34\x62\xeb\x2e\xdf\x4c\xc7\x0b\x52\x70\xdb\xab\xb2\xf9\x79\xea\x4d\x39\x92\xae\x85\x0d\xa3\xac\xb8\xcb\x79\xa7\x59\xbc\x02\x20\x25\xea\x41\xf0\xf6\x7c\xad\x6e\x8f\x36\x4f\x71\x28\x52\x7b\x1c\x86\x0f\x35\x0f\x00\x1f\xb9\x82\x51\xd9\xf8\x9c\xe7\x0f\xab\x52";
    let times = [20270101000000, 20250201000000, 20410101000000, 20270229000000];
    let raw: u8[32] = [1; 32];
    for i in 24 {
        let kind = i / 4;
        var data = str(if kind == 0 { root1 } else if kind == 1 { mid } else if kind == 2 { leaf } else if kind == 3 { raw[..] } else if kind == 4 { raw[..31] } else { root1[..root1.len - 1] });
        let old = str(data);
        let expected = if kind == 3 { i % 4 != 3 } else { kind < 2 && i % 4 == 0 };
        let ok = cloud_kube::node_anchor(data, times[i % 4]);
        law(1010 + i, expected, ok, data[..] == old[..]);
    }
}
fn rotation_cases() {
    let key: u8[32] = [5; 32];
    for i in 256 {
        var active = cloud_kube::NodeIdentity { "current", key, 2 };
        var next = cloud_kube::NodeIdentity { "candidate", key, 3 };
        let versions = [3, 2, 1, 0];
        next.generation = versions[i % 4];
        if (i & 4) != 0 { next.leaf = "current"; }
        if (i & 8) != 0 { next.key = key[..31]; }
        var n = cloud_kube::Node { "worker", "test", "id", "version", .. };
        n.lease = "lease";
        n.revision = "rv";
        if (i & 16) != 0 { n.uid = ""; }
        if (i & 32) != 0 { n.version = ""; }
        if (i & 64) != 0 { n.lease = ""; }
        if (i & 128) != 0 { n.revision = ""; }
        let prior = n;
        let allowed = cloud_kube::rotation_ready(active, next, n);
        // An invalid port prevents any network write even in the admitted case.
        let rc = cloud_kube::rotate_mtls("127.0.0.1", 0, 100, 5000000, 40, "localhost", key, 20260101000000, next, active, n);
        let kept = n.uid[..] == prior.uid[..] && n.version[..] == prior.version[..] && n.lease[..] == prior.lease[..] && n.revision[..] == prior.revision[..] && active.generation == 2 && active.key[..] == key[..] && active.leaf[..] == "current";
        law(1034 + i, i == 0, allowed, kept && rc == (if i == 0 { -1 } else { -7 }));
    }
}

fn recovery_cases() {
    var n = cloud_kube::Node { "worker", "test", "id", "version", .. };
    n.lease = "lease"; n.revision = "rv"; n.renewed = 100; n.duration = 40;
    let j = cloud_kube::NodeJournal { node: n, leaf: "old", pending: "fresh", generation: 1, target: 200, seconds: 40, .. };
    for i in 192 {
        var observed = n;
        if (i & 1) != 0 { observed.name = "other"; }
        if (i & 2) != 0 { observed.machine = "new"; }
        if (i & 4) != 0 { observed.uid = "recreated"; }
        if (i & 8) != 0 { observed.lease = "another"; }
        if (i & 16) != 0 { observed.revision = "next"; }
        if (i & 32) != 0 { observed.duration = 41; }
        observed.renewed = 100 * (1 + i / 64);
        let rc = cloud_kube::recovery_action(j, observed);
        let expected = if i == 0 { 1 } else if i == 80 { 0 } else if i % 16 != 0 { -4 } else { 409 };
        law(1290 + i, i == 0 || i == 80, rc == 1 || rc == 0, rc == expected && j.generation == 1 && j.node.revision[..] == "rv" && j.pending[..] == "fresh");
    }
}

fn supervisor_cases() {
    let addresses = ["192.0.2.1", "2001:db8::2", "::1,127.0.0.1", "192.0.2.1,::1", "127.0.0.1,127.0.0.2", "256.0.0.1", "::1,", "::1\r\n"];
    let modes = ["basic", "bearer", "mtls", "basic", "bearer", "mtls", "other", "basic"];
    let values = ["fixture", "abcdef.0123456789abcdef", "", "", "abcdef.0123456789abcdeZ", "unexpected", "x", "a\r\nb"];
    for i in 512 {
        let a = i % 8;
        let b = i / 8 % 8;
        let server = if (i & 64) == 0 { "localhost" } else { "localhost/other" };
        let node = if (i & 128) == 0 { "worker-a" } else { "a..b" };
        let password = if (i & 256) == 0 { "0123456789abcdef0123456789abcdef" } else { "0123456789abcdef0123456789abcdeZ" };
        let valid = cloud_kube::supervisor_fields(server, 6443, node, addresses[a], password, modes[b], values[b]);
        law(1482 + i, i < 64 && a < 4 && b < 3, valid, password.len == 32);
    }
    let codes = [200, 201, 307, 401, 403, 500, -7, -3];
    let bodies = ["-----BEGIN CERTIFICATE-----\nraw", "-----BEGIN CERTIFICATE-----\nPRIVATE KEY", "", "not PEM"];
    for i in 64 {
        let code = codes[i % 8];
        let body = bodies[i / 8 % 4];
        var pem = str(if i < 32 { "" } else { "keep" });
        let rc = cloud_kube::supervisor_reply(code, body, pem);
        let expected = if i >= 32 { -1 } else if i == 0 { 0 } else if code == 200 { -4 } else { code };
        let after = if i >= 32 { "keep" } else if i == 0 { body } else { "" };
        law(1994 + i, i == 0, rc == 0, rc == expected && pem[..] == after);
    }
}

fn join_cases() {
    let pin = "ba405177acfedc0553b56fa6c019a16ce59567c9859200a87266273b2f10606a";
    let prefixes = ["K10", "K1", "k10", ""];
    let digests: u8[..64][4] = [str(pin), str(pin[..63]), str("X", pin[1..]), str("")];
    let tails = ["::node:x", "::server:ab:c", "::abcdef.0123456789abcdef", "::node:", "::admin:x", "::abcdef.0123456789abcdeZ", ":node:x", "::node:x\n"];
    let offsets = [74, 76, 69];
    for i in 128 {
        let value = str(prefixes[i / 32], digests[i / 8 % 4], tails[i % 8]);
        let pos = cloud_kube::join_offset(value);
        let want = if i < 3 { offsets[i] } else { -1 };
        law(2058 + i, i < 3, pos > 0, pos == want);
    }
    let root = "-----BEGIN CERTIFICATE-----\nMIIBZjCCAQugAwIBAgIUW9ttNqWRO1QUqGnxsekLYJ3vA6owCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEcm9vdDAeFw0yNjEyMTIxNjEwMTJaFw0zNjEyMDkxNjEwMTJaMA8xDTALBgNVBAMMBHJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATfJa4rzXcJCC05tErLLm2XZnszNdR+/VC+BnpRZ/1jvLWr5L4gwCEqbrZPOuK+aS9anQ0Xg44ncUL8D6GFXPPso0UwQzASBgNVHRMBAf8ECDAGAQH/AgEBMA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUDoPQY72WwPn4JpMM9yCFP8eJNBUwCgYIKoZIzj0EAwIDSQAwRgIhANniTMrb93/Kpvg729+9xl3SR2yocyxs6FVIHTrAk5w1AiEAsuo3xYZHr+0BDHQdLbcuUiVXavImSmvM3MuvRWGZ1q4=\n-----END CERTIFICATE-----\n";
    let mid = "-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIUTgdhg2/+S0r4vc5iUYPjfOrADR4wCgYIKoZIzj0EAwIwDzENMAsGA1UEAwwEcm9vdDAeFw0yNjEyMTIxNjEwMTJaFw0yOTA5MDcxNjEwMTJaMA4xDDAKBgNVBAMMA21pZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFXQEfSTogDUWAd+zwFUgd4cfEsKMe3fRIHHOj12bjQLKI0c4P8s9I9j9eXFxMkmy71GTr34zUVWoMp/f7TQEM2jZjBkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQjIkM/91sLJEaIYC1YilxZ4H04WTAfBgNVHSMEGDAWgBQOg9BjvZbA+fgmkwz3IIU/x4k0FTAKBggqhkjOPQQDAgNIADBFAiEAyCNqhT646gZmm/cu/VpPo23nYSkX3QRy4x43QKkH4x8CIF8p2F08f8T0QIZgzlHbUECCaPqgqrSgYisvuzfUSxV1\n-----END CERTIFICATE-----\n";
    let bundles: u8[..2400][8] = [str(root), str(mid, root), str(root, "\n"), str(mid), str(root, mid), str(root, root), str(mid, root, mid), str(root, "other")];
    let pins = [pin, "f6ddae77ee5c387d7bde4c5f35bc6c3973aa59f8741fb3879ad0c740227f7d35"];
    for i in 64 {
        let k = i % 8;
        let clock = if (i & 16) == 0 { 20270101000000 } else { 20410101000000 };
        var dest = str(if i < 32 { "" } else { "keep" });
        let ok = cloud_kube::pinned_ca(bundles[k], pins[i / 8 % 2], clock, dest);
        let expected = i == 0 || i == 9;
        let after = if expected { "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x5b\xdb\x6d\x36\xa5\x91\x3b\x54\x14\xa8\x69\xf1\xb1\xe9\x0b\x60\x9d\xef\x03\xaa\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd9\xe2\x4c\xca\xdb\xf7\x7f\xca\xa6\xf8\x3b\xdb\xdf\xbd\xc6\x5d\xd2\x47\x6c\xa8\x73\x2c\x6c\xe8\x55\x48\x1d\x3a\xc0\x93\x9c\x35\x02\x21\x00\xb2\xea\x37\xc5\x86\x47\xaf\xed\x01\x0c\x74\x1d\x2d\xb7\x2e\x52\x25\x57\x6a\xf2\x26\x4a\x6b\xcc\xdc\xcb\xaf\x45\x61\x99\xd6\xae" } else if i < 32 { "" } else { "keep" };
        law(2186 + i, expected, ok, dest[..] == after);
    }
    agent_cases();
    for i in 32 {
        let k = i % 8;
        let clock = if i % 16 < 8 { 20270101000000 } else { 20410101000000 };
        var dest = str(if i < 16 { "" } else { "keep" });
        let ok = cloud_kube::client_anchor(bundles[k], clock, dest);
        let expected = i == 0 || i == 2;
        let after = if expected { "\x30\x82\x01\x66\x30\x82\x01\x0b\xa0\x03\x02\x01\x02\x02\x14\x5b\xdb\x6d\x36\xa5\x91\x3b\x54\x14\xa8\x69\xf1\xb1\xe9\x0b\x60\x9d\xef\x03\xaa\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x1e\x17\x0d\x32\x36\x31\x32\x31\x32\x31\x36\x31\x30\x31\x32\x5a\x17\x0d\x33\x36\x31\x32\x30\x39\x31\x36\x31\x30\x31\x32\x5a\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04\x72\x6f\x6f\x74\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\xdf\x25\xae\x2b\xcd\x77\x09\x08\x2d\x39\xb4\x4a\xcb\x2e\x6d\x97\x66\x7b\x33\x35\xd4\x7e\xfd\x50\xbe\x06\x7a\x51\x67\xfd\x63\xbc\xb5\xab\xe4\xbe\x20\xc0\x21\x2a\x6e\xb6\x4f\x3a\xe2\xbe\x69\x2f\x5a\x9d\x0d\x17\x83\x8e\x27\x71\x42\xfc\x0f\xa1\x85\x5c\xf3\xec\xa3\x45\x30\x43\x30\x12\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x08\x30\x06\x01\x01\xff\x02\x01\x01\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14\x0e\x83\xd0\x63\xbd\x96\xc0\xf9\xf8\x26\x93\x0c\xf7\x20\x85\x3f\xc7\x89\x34\x15\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03\x49\x00\x30\x46\x02\x21\x00\xd9\xe2\x4c\xca\xdb\xf7\x7f\xca\xa6\xf8\x3b\xdb\xdf\xbd\xc6\x5d\xd2\x47\x6c\xa8\x73\x2c\x6c\xe8\x55\x48\x1d\x3a\xc0\x93\x9c\x35\x02\x21\x00\xb2\xea\x37\xc5\x86\x47\xaf\xed\x01\x0c\x74\x1d\x2d\xb7\x2e\x52\x25\x57\x6a\xf2\x26\x4a\x6b\xcc\xdc\xcb\xaf\x45\x61\x99\xd6\xae" } else if i < 16 { "" } else { "keep" };
        law(3018 + i, expected, ok, dest[..] == after);
    }
}

fn agent_cases() {
    let ports = ["6443", "1", "65535", "0", "65536", "\"6443\"", "null", "-1"];
    let ranges = ["{\"Base\":30000,\"Size\":2768}", "{\"Base\":65535,\"Size\":1}", "{\"Base\":1,\"Size\":65535}", "{\"Base\":0,\"Size\":1}", "{\"Base\":65535,\"Size\":2}", "{\"Base\":80,\"Size\":0}", "{\"Base\":1,\"Size\":9223372036854775807}", "null"];
    let names = ["[\"10.43.0.10\"]", "[\"10.43.0.10\",\"fd00::a\"]", "[\"10.43.0.11\"]", "[\"10.43.0.10\",\"10.43.0.11\"]"];
    let apis = [8443, 1, 65535];
    let base = [30000, 65535, 1, 0, 0, 0, 0, 0];
    let last = [32767, 65535, 65535, 0, 0, 0, 0, 0];
    let start = "{\"SupervisorPort\":6443,\"ClusterDomain\":\"cluster.local\",\"ClusterDNS\":\"10.43.0.10\",\"ClusterIPRange\":{\"IP\":\"10.42.0.0\",\"Mask\":\"//8AAA==\"},";
    for i in 512 {
        let a = i % 8;
        let b = i / 8 % 8;
        let c = i / 64 % 4;
        let policy = i < 256;
        var doc = str(start, "\"HTTPSPort\":", ports[a], ",\"ServiceNodePortRange\":", ranges[b], ",\"ClusterDNSs\":", names[c], if policy { ",\"ServiceIPRange\":{\"IP\":\"10.43.0.0\",\"Mask\":\"//8AAA==\"}}" } else { ",\"DisableNPC\":true}" });
        var out = cloud_kube::AgentControl { 443, 42, "previous", "prior", "pods", "services", 3, 4, false };
        let ok = cloud_kube::agent_control(doc, out);
        let want = a < 3 && c < 2 && (b < 3 || (!policy && b == 7));
        var kept = out.https == 443 && out.supervisor == 42 && out.domain[..] == "previous" && out.dns[..] == "prior" && out.pods[..] == "pods" && out.services[..] == "services" && out.first_port == 3 && out.last_port == 4 && !out.policy;
        if want {
            kept = cloud_kube::api_port(out, 8443) == apis[a] && out.policy == policy && out.domain[..] == "cluster.local" && out.dns[..] == (if c == 0 { "10.43.0.10" } else { "10.43.0.10,fd00::a" }) && out.pods[..] == "10.42.0.0/16" && out.services[..] == (if policy { "10.43.0.0/16" } else { "" }) && out.first_port == base[b] && out.last_port == last[b];
        }
        law(2250 + i, want, ok, kept);
    }
    let masks = [0, 128, 192, 224, 240, 248, 252, 254, 255];
    for i in 256 {
        let mask: u8[4] = [255, 255, i as u8, 0];
        var encoded = str("");
        base64::encode(encoded, mask);
        var doc = str("{\"HTTPSPort\":6443,\"SupervisorPort\":6443,\"ClusterDomain\":\"cluster.local\",\"ClusterDNS\":\"10.43.0.10\",\"DisableNPC\":true,\"ClusterIPRange\":{\"IP\":\"10.42.0.0\",\"Mask\":\"", encoded, "\"}}");
        var out = cloud_kube::AgentControl { pods: "old", .. };
        let ok = cloud_kube::agent_control(doc, out);
        var expected = str("old");
        for j in 9 { if masks[j] == i { expected = str("10.42.0.0/", 16 + j); } }
        law(2762 + i, expected[..] != "old", ok, out.pods[..] == expected[..]);
    }
}

fn feed_cases() {
    let path = "/api/v1/nodes?watch=true&allowWatchBookmarks=true&timeoutSeconds=1&resourceVersion=";
    let safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    for i in 256 {
        let single: u8[1] = [i as u8];
        let query = cloud_kube::node_query(single, 1);
        let expected = i >= 33 && i <= 126;
        var post = query.len == 0;
        if expected && starts_with(query, path) {
            let tail = query[path.len..];
            if contains(safe, single[0]) { post = tail == single[..]; }
            else if tail.len == 3 && tail[0] == 37 {
                let a = ascii::hex_value(tail[1]);
                let b = ascii::hex_value(tail[2]);
                post = a >= 0 && b >= 0 && 16 * a + b == i;
            }
        }
        law(3050 + i, expected, query.len > 0, post);
    }
    let clocks = [-1, 0, 1, 2, 29, 30, 31, 60];
    let lengths = [0, 1, 2, 127, 254, 255, 256, 257];
    for i in 64 {
        let c = i / 8;
        let l = i % 8;
        var cursor = str("");
        for j in lengths[l] { cursor.push(65); }
        let query = cloud_kube::node_query(cursor, clocks[c]);
        let list = c == 1 && l == 0;
        let watch = c >= 2 && c <= 5 && l >= 1 && l <= 5;
        let expected = if list { str("/api/v1/nodes") } else if watch { str("/api/v1/nodes?watch=true&allowWatchBookmarks=true&timeoutSeconds=", clocks[c], "&resourceVersion=", cursor) } else { str("") };
        law(3306 + i, list || watch, query.len > 0, query[..] == expected[..]);
    }
}

fn resume_cases() {
    let statuses = [200, 410, 401, 403, 408, 429, 499, 500, 503, 599, 600, -1, -2, -3, -4, -7];
    let cursors = ["", "v2+", "bad\n", "v1"];
    let failures = [0, 1, 5, 7];
    let delays = [100, 200, 3200, 6400];
    var index = 3370;
    for si in 16 { for c in 4 { for old in 2 { for bad in 4 { for d in 4 {
        let status = statuses[si];
        let applied = cursors[c];
        let prior = if old == 0 { "" } else { "v1" };
        var state = cloud_kube::NodeFeed { cursor: prior, ticket: 42, pending: bad != 3, relist: old == 0, failures: failures[d], ready_ms: 800, started_ms: 1000, .. };
        let ticket = if bad == 1 { 41 } else { 42 };
        let now = if bad == 2 { 999 } else { 1001 };
        let rc = cloud_kube::finish_feed(ticket, now, status, applied, state);
        let reject = bad != 0 || (si != 0 && c != 0);
        let accept = !reject && si == 0 && (c == 1 || c == 3);
        let retry = si == 4 || si == 5 || si == 7 || si == 8 || si == 9 || si == 11 || si == 13 || si == 15;
        let result = if reject { 4 } else if accept { 0 } else if si < 2 { 2 } else if retry { 1 } else { 3 };
        let sleeping = result == 1 || result == 2;
        let delayed = old == 1 && (si == 11 || si == 13 || si == 15) && d < 2;
        let ready = if reject { 800 } else if sleeping { 1001 + (if delayed { 1000 } else { delays[d] }) } else { 1001 };
        let count = if accept { 0 } else if sleeping && d < 3 { failures[d] + 1 } else { failures[d] };
        let post = rc == result && state.ticket == 42 && state.pending == (reject && bad != 3) && state.relist == (result == 2 || (old == 0 && !accept)) && state.stopped == (result == 3) && state.cursor[..] == (if accept { applied } else { prior }) && state.failures == count && state.ready_ms == ready && state.started_ms == 1000;
        law(index, accept, rc == 0, post);
        index += 1;
    } } } } }
    let versions = ["v1.28.0+k3s1", "v01.028", "v1.29.0-rc.1", "v1.28.0-rc.1", "1.27.99", "bad", "1.28.0-01", "18446744073709551616"];
    let verdicts = [0, 0, 0, -1, -1, -2, -2, -2];
    for a in 8 { for b in 8 { for page in 2 {
        let x = fixture_node("a", versions[a]);
        let y = fixture_node("b", versions[b]);
        let body = str("{\"kind\":\"NodeList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"42\",\"continue\":\"", if page == 1 { "next" } else { "" }, "\"},\"items\":[", x, ",", y, "]}");
        var report = cloud_kube::VersionReport { revision: "old", failed: "past", checked: 9 };
        let rc = cloud_kube::control_versions(body, report);
        let expected = if page == 1 { -4 } else if verdicts[a] != 0 { verdicts[a] } else { verdicts[b] };
        let failed = if page == 1 { "past" } else if verdicts[a] != 0 { "a" } else if verdicts[b] != 0 { "b" } else { "" };
        let count = if page == 1 { 9 } else if verdicts[a] != 0 { 1 } else { 2 };
        let post = rc == expected && report.checked == count && report.failed[..] == failed && report.revision[..] == (if page == 1 { "old" } else { "42" });
        law(index, expected == 0, rc == 0, post);
        index += 1;
    } } }
    let samples = ["", "x 1", "x 1\n"];
    for code in [-2, -1, 200, 206, 503] { for i in samples.len { for budget in [-1, 0, 3, 4, 8388608, 8388609] {
        var body = str("previous");
        let rc = cloud_kube::commit_metrics(code, samples[i], budget, body);
        let expected = if budget < samples[i].len || budget == 8388609 || code == -2 { -2 } else if code != 200 { -5 } else if i != 2 { -4 } else { 0 };
        law(index, expected == 0, rc == 0, rc == expected && body[..] == (if expected == 0 { "x 1\n" } else { "previous" }));
        index += 1;
    } } }
    let base_doc = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"cp\",\"uid\":\"node1\",\"resourceVersion\":\"17\"";
    let guard_ops = "[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"node1\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"17\"}";
    let keys = ["a", "k3s.io/name", "_bad", "x/y/z", "a~/b", "Upper/x", "a/", "/a", "a_B.1"];
    let paths = ["a", "k3s.io~1name", "", "", "", "", "", "", "a_B.1"];
    let groups = ["annotations", "labels"];
    for field in 2 { for i in keys.len { for rm in 2 { for state in 3 {
        let map = groups[field];
        let pair = str("\"", keys[i], "\":\"old\"");
        let present_map = str(",\"", map, "\":{", if state == 2 { pair[..] } else { "" }, "}");
        let doc = str(base_doc, if state == 0 { "" } else { present_map[..] }, "}}");
        let ops = [cloud_kube::MetadataEdit { field == 1, keys[i], if rm == 1 { "" } else { "ok" }, rm == 1 }];
        var body = str("old"); var owner = str("previous");
        let rc = cloud_kube::metadata_patch("cp", doc, ops, body, owner);
        let want = paths[i].len > 0;
        var text = str(guard_ops);
        if rm == 0 {
            if state == 0 { text.append(str(",{\"op\":\"add\",\"path\":\"/metadata/", map, "\",\"value\":{}}")); }
            text.append(str(",{\"op\":\"add\",\"path\":\"/metadata/", map, "/", paths[i], "\",\"value\":\"ok\"}"));
        } else if state == 2 { text.append(str(",{\"op\":\"remove\",\"path\":\"/metadata/", map, "/", paths[i], "\"}")); }
        text.append("]");
        let post = if want { body[..] == text[..] && owner[..] == "node1" } else { rc == -1 && body[..] == "old" && owner[..] == "previous" };
        law(index, want, rc == 0, post); index += 1;
    } } } }
    let entries = ["", "\"a\":\"\"", "\"a\":\"x\"", "\"a\":\"y\""];
    for field in 2 { for intent in 3 { for i in entries.len { for same in 2 { for status in [200, 201, 409, 422, -3] {
        let doc = str(base_doc, ",\"", groups[field], "\":{", entries[i], "}}}");
        let ops = [cloud_kube::MetadataEdit { field == 1, "a", if intent == 2 { "x" } else { "" }, intent == 0 }];
        var stored = str("old");
        let rc = cloud_kube::accept_metadata("cp", if same == 1 { "node1" } else { "node2" }, ops, status, doc, stored);
        let want = same == 1 && status == 200 && intent == i;
        let expected = if status == 409 || status == 422 || status == -3 { status } else if want { 0 } else { -4 };
        law(index, want, rc == 0, rc == expected && stored[..] == (if want { doc[..] } else { "old" })); index += 1;
    } } } } }
    let phases = ["start", "prepare", "rotate", "rotate_keys", "reencrypt_request", "reencrypt_active", "reencrypt_finished", "", "prep", "start-"];
    let raw = ["abc", "abc\n", "{}", "{}\n", "a\x00b", ""];
    let hex = ["ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb", "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", "ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356", "59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138", ""];
    for a in phases.len { for b in raw.len {
        var result = str("keep");
        let rc = cloud_kube::config_record(phases[a], raw[b], result);
        let want = a < 7 && b < 5;
        let post = if want { result[..] == str(phases[a], "-", hex[b]) } else { result[..] == "keep" && rc == -1 };
        law(index, want, rc == 0, post); index += 1;
    } }
    let variants: u8[..65][6] = [str(hex[0]), str(hex[0][..63]), str(hex[0], "0"), str("A", hex[0][1..]), str(hex[0][..63], "g"), str(hex[0], "\n")];
    for a in phases.len { for b in variants.len {
        let record = str(phases[a], "-", variants[b]);
        let valid = cloud_kube::valid_stage(record);
        law(index, a < 7 && b == 0, valid, record[..] == str(phases[a], "-", variants[b])); index += 1;
    } }
    let expected_record = str("start-", hex[0]);
    let records: u8[..83][4] = [str(""), str(expected_record), str("start-", hex[1]), str("prepare-", hex[0])];
    for a in 4 { for b in 4 { for order in 2 { for page in 2 {
        let local = stage_item("cp", records[a]); let peer = stage_item("peer", records[b]);
        let pair = if order == 0 { str(local, ",", peer) } else { str(peer, ",", local) };
        let body = str("{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"3\",\"continue\":\"", if page == 1 { "more" } else { "" }, "\"},\"items\":[", pair, "]}");
        let code = cloud_kube::stage_agreement(body, "cp", expected_record);
        let expected = if page == 1 { -4 } else if a >= 2 || b >= 2 { -9 } else if a == 0 { -10 } else { 0 };
        law(index, expected == 0, code == 0, code == expected); index += 1;
    } } } }
    let fields = ["k3s.io/internal-ip", "k3s.io/external-ip", "k3s.io/internal-dns", "k3s.io/external-dns", "k3s.io/hostname"];
    let tags = ["InternalIP", "ExternalIP", "InternalDNS", "ExternalDNS", "Hostname"];
    let ann = ["", "a", "a,b"];
    let legacy = ["", "legacy"];
    for group in 5 { for a in 3 { for l in 2 { for custom in 2 {
        let key = fields[group];
        let extra = if group == 0 { "" } else { "\"k3s.io/internal-ip\":\"10.0.0.1\"," };
        let provider = if custom == 1 { "fixture://node" } else { "" };
        let doc = str("{\"kind\":\"Node\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"node\",\"uid\":\"a\",\"resourceVersion\":\"1\",\"annotations\":{", extra, "\"", key, "\":\"", ann[a], "\"},\"labels\":{\"", key, "\":\"", legacy[l], "\"}},\"spec\":{\"providerID\":\"", provider, "\"}}");
        var result = cloud_kube::Instance { provider: "old", .. };
        let code = cloud_kube::instance_metadata("node", doc, result);
        let count = if a == 0 { if group == 2 || group == 3 { 0 } else { l } } else if group == 4 { 1 } else { a };
        let offset = if group == 0 { 0 } else { 1 };
        let want = count + offset > 0;
        var post = code == -11 && result.provider[..] == "old" && result.addresses.len == 0;
        if want {
            post = result.provider[..] == (if custom == 1 { "fixture://node" } else { "k3s://node" }) && result.addresses.len == count + offset;
            if offset == 1 { post = post && result.addresses[0].address[..] == "10.0.0.1"; }
            if count > 0 {
                let value = if a == 0 { "legacy" } else if group == 4 && a == 2 { "a,b" } else { "a" };
                post = post && result.addresses[offset].kind[..] == tags[group] && result.addresses[offset].address[..] == value;
            }
            if count == 2 { post = post && result.addresses[offset + 1].kind[..] == tags[group] && result.addresses[offset + 1].address[..] == "b"; }
        }
        law(index, want, code == 0, post); index += 1;
    } } } }
    let choices = ["10.0.0.2", "010.0.0.002", "::ffff:a00:2", "2001:db8::1", "192.0.2.1", "10.0.0.2,2001:db8::1", "2001:db8::1,10.0.0.2", "192.0.2.1,2001:db8::1", "10.0.0.1,192.0.2.1", "::,10.0.0.1", "10.0.0.9", "", ",", "10.0.0.1,", " 10.0.0.1", "10.0.0.1,2001:db8::1,192.0.2.1"];
    let order = ["23", "23", "23", "13", "3012", "213", "123", "31", "", "", "", "", "", "", "", ""];
    let values = ["10.0.0.1", "2001:db8::1", "10.0.0.2", "192.0.2.1"];
    for tail in 3 { for i in choices.len {
        var source = cloud_kube::Instance { provider: "source", .. };
        for j in values.len { assert(cloud_kube::instance_add(source, if j == 3 { "ExternalIP" } else { "InternalIP" }, values[j])); }
        for j in tail { assert(cloud_kube::instance_add(source, "InternalDNS", str("host", j))); }
        var chosen = cloud_kube::Instance { provider: "keep", .. };
        let rc = cloud_kube::select_addresses(choices[i], source, chosen);
        let want = order[i].len > 0;
        var post = rc == -12 && chosen.provider[..] == "keep" && chosen.addresses.len == 0;
        if want {
            post = chosen.provider[..] == "source" && chosen.addresses.len == order[i].len + tail;
            for j in order[i].len {
                let k = order[i][j] - 48;
                post = post && chosen.addresses[j].address[..] == values[k] && chosen.addresses[j].kind[..] == (if k == 3 { "ExternalIP" } else { "InternalIP" });
            }
            for j in tail { post = post && chosen.addresses[order[i].len + j].address[..] == str("host", j); }
        }
        law(index, want, rc == 0, post && source.addresses.len == 4 + tail); index += 1;
    } }
    let ip = "{\"type\":\"InternalIP\",\"address\":\"10.0.0.1\"}";
    let dns = "{\"type\":\"InternalDNS\",\"address\":\"a.invalid\"}";
    let sent = str("{\"metadata\":{\"uid\":\"abc\",\"resourceVersion\":\"2\"},\"status\":{\"addresses\":[", ip, ",", dns, "]}}");
    for status in [200, 201, 409, 422, -3] { for same in 2 { for addr in 4 { for flag in 2 {
        var list = str("");
        if addr == 0 { list.append(str(ip, ",", dns)); }
        if addr == 1 { list.append(str(dns, ",", ip)); }
        if addr == 2 { list.append(ip); }
        let reply = str("{\"kind\":\"Node\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"cp\",\"uid\":\"", if same == 1 { "abc" } else { "def" }, "\",\"resourceVersion\":\"3\"},\"status\":{\"addresses\":[", list, "]}}");
        var snapshot = str("old"); var changed = flag == 1;
        let rc = cloud_kube::accept_addresses("cp", sent, status, reply, snapshot, changed);
        let want = status == 200 && same == 1 && addr == 0;
        let expected = if want { 0 } else if status == 200 || status == 201 { -4 } else { status };
        let post = if want { changed && snapshot[..] == reply[..] } else { changed == (flag == 1) && snapshot[..] == "old" };
        law(index, want, rc == 0, rc == expected && post); index += 1;
    } } } }
    let begin_node = "{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n\",\"uid\":\"id\",\"resourceVersion\":\"12\",\"labels\":{";
    let mark = "{\"key\":\"node.cloudprovider.kubernetes.io/uninitialized\",\"effect\":\"NoSchedule\"}";
    let beta = ["beta.kubernetes.io/instance-type", "failure-domain.beta.kubernetes.io/region", "failure-domain.beta.kubernetes.io/zone"];
    let stable = ["node.kubernetes.io/instance-type", "topology.kubernetes.io/region", "topology.kubernetes.io/zone"];
    let choices_label = ["", "", "blue", "green"];
    for g in 3 { for old in 4 { for current in 4 { for init in 2 {
        var labels = str("\"example.org/keep\":\"v\"");
        if old > 0 { labels.append(str(",\"", beta[g], "\":\"", choices_label[old], "\"")); }
        if current > 0 { labels.append(str(",\"", stable[g], "\":\"", choices_label[current], "\"")); }
        let doc = str(begin_node, labels, "},\"annotations\":{\"k3s.io/internal-ip\":\"10.1.2.3\"}},\"spec\":{\"taints\":[", if init == 1 { mark } else { "" }, "]}}");
        var patch = str("keep"); var plan = cloud_kube::CloudPlan { .. };
        let rc = cloud_kube::cloud_plan("n", doc, patch, plan);
        let target = if init == 0 { choices_label[old] } else if g == 0 && current < 2 { "k3s" } else { choices_label[current] };
        let set = if init == 0 { old > 0 } else { g == 0 || current >= 2 };
        let write = init == 1 || (old > 0 && current != old);
        let post = (patch.len != 0) == write && plan.remove.len == init && plan.set[g + 3] == set && plan.set[g] == (init == 1 && set) && (!set || plan.values[g + 3][..] == target);
        law(index, true, rc == 0, post); index += 1;
    } } } }
    let ips = ["", "10.1.2.3", "192.0.2.77", "10.1.2.3,10.1.2.4"];
    for match_uid in 2 { for internal in 2 { for i in ips.len { for init in 2 {
        let doc = str(begin_node, "},\"annotations\":{\"k3s.io/internal-ip\":\"", if internal == 1 { "10.1.2.3" } else { "" }, "\",\"alpha.kubernetes.io/provided-node-ip\":\"", ips[i], "\"}},\"spec\":{\"taints\":[", if init == 1 { mark } else { "" }, "]}}");
        var patch = str("keep"); var plan = cloud_kube::CloudPlan { uid: "old", .. };
        let rc = cloud_kube::bound_cloud_plan("n", doc, if match_uid == 1 { "id" } else { "other" }, patch, plan);
        let expected = if match_uid == 0 { -14 } else if init == 0 { 0 } else if internal == 0 { -11 } else if i == 1 { 0 } else { -12 };
        let post = if expected == 0 { plan.uid[..] == "id" && (patch.len > 0) == (init == 1) } else { patch[..] == "keep" && plan.uid[..] == "old" };
        law(index, expected == 0, rc == 0, rc == expected && post); index += 1;
    } } } }
    let seed = str(begin_node, "},\"annotations\":{\"k3s.io/internal-ip\":\"10.1.2.3\"}},\"spec\":{\"taints\":[", mark, "]}}");
    var ops = str(""); var initial_plan = cloud_kube::CloudPlan { .. };
    assert(cloud_kube::cloud_plan("n", seed, ops, initial_plan) == 0);
    for status in [200, 201, 409, 422, -3] { for uid_ok in 2 { for label_ok in 2 { for clean in 2 { for provider_ok in 2 {
        let reply = str("{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"n\",\"uid\":\"", if uid_ok == 1 { "id" } else { "other" }, "\",\"resourceVersion\":\"14\",\"labels\":{\"beta.kubernetes.io/instance-type\":\"k3s\",\"node.kubernetes.io/instance-type\":\"", if label_ok == 1 { "k3s" } else { "stale" }, "\"}},\"spec\":{\"providerID\":\"", if provider_ok == 1 { "k3s://n" } else { "other" }, "\",\"taints\":[", if clean == 1 { "" } else { mark }, "]}}");
        var result = str("keep");
        let rc = cloud_kube::cloud_ack("n", initial_plan, status, reply, result);
        let want = status == 200 && uid_ok + label_ok + clean + provider_ok == 4;
        let expected = if want { 0 } else if status == 200 || status == 201 { -4 } else { status };
        law(index, want, rc == 0, rc == expected && result[..] == (if want { reply[..] } else { "keep" })); index += 1;
    } } } } }
    let svc_head = "{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"app\",\"uid\":\"svc\",\"resourceVersion\":\"21\"},\"spec\":{\"type\":\"LoadBalancer\",\"externalTrafficPolicy\":\"";
    let node_head = "{\"kind\":\"NodeList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"11\"},\"items\":[{\"metadata\":{\"name\":\"n\"},\"status\":{\"addresses\":[";
    let inside = "{\"type\":\"InternalIP\",\"address\":\"10.0.0.1\"}";
    let node_list = str(node_head, inside, "]}}]}");
    let endpoints = ["{\"targetRef\":{\"kind\":\"Pod\"},\"conditions\":{\"ready\":true},\"nodeName\":\"n\"}", "{\"targetRef\":{\"kind\":\"Pod\"},\"conditions\":{\"ready\":false},\"nodeName\":\"n\"}", "{\"targetRef\":{\"kind\":\"Node\"},\"conditions\":{\"ready\":true},\"nodeName\":\"n\"}", "{\"targetRef\":{\"kind\":\"Pod\"},\"conditions\":{},\"nodeName\":\"n\"}"];
    for local in 2 { for endpoint in 4 { for scheduled in 2 { for address in 2 { for ready in 2 { for matching in 2 { for rootless in 2 {
        let service = str(svc_head, if local == 1 { "Local" } else { "Cluster" }, "\",\"ipFamilies\":[\"IPv4\"]}}");
        let slices = str("{\"kind\":\"EndpointSliceList\",\"apiVersion\":\"discovery.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"2\"},\"items\":[{\"metadata\":{\"namespace\":\"app\",\"labels\":{\"kubernetes.io/service-name\":\"web\"}},\"endpoints\":[", endpoints[endpoint], "]}]}");
        let pods = str("{\"kind\":\"PodList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"2\"},\"items\":[{\"metadata\":{\"namespace\":\"sys\",\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"", if matching == 1 { "app" } else { "other" }, "\"}},\"spec\":{\"nodeName\":\"", if scheduled == 1 { "n" } else { "" }, "\"},\"status\":{\"podIP\":\"", if address == 1 { "10.2.0.1" } else { "" }, "\",\"conditions\":[{\"type\":\"Ready\",\"status\":\"", if ready == 1 { "True" } else { "False" }, "\"}]}}]}");
        var doc = str("old"); var view = cloud_kube::ServiceView { .. };
        let rc = cloud_kube::lb_plan("app", "web", "sys", service, pods, node_list, slices, rootless == 1, doc, view);
        let eligible = (local == 0 || endpoint == 0) && scheduled + address + ready + matching == 4;
        let ip = if rootless == 1 { "127.0.0.1" } else { "10.0.0.1" };
        let post = if eligible { view.ingress.len == 1 && view.ingress[0][..] == ip && find(doc, ip) >= 0 } else { doc.len == 0 && view.ingress.len == 0 };
        law(index, true, rc == 0, post && view.uid[..] == "svc"); index += 1;
    } } } } } } }
    let external = ["", "{\"type\":\"ExternalIP\",\"address\":\"192.0.2.1\"}", "{\"type\":\"ExternalIP\",\"address\":\"2001:db8::1\"}"];
    let families = ["\"IPv4\"", "\"IPv6\"", "\"IPv4\",\"IPv6\"", "\"IPv6\",\"IPv4\""];
    let selected = ["10.0.0.1", "192.0.2.1", "2001:db8::1"];
    for mode in 3 { for family in 4 { for order in 2 { for loopback in 2 {
        let svc = str(svc_head, "Cluster\",\"ipFamilies\":[", families[family], "]}}");
        var view = cloud_kube::ServiceView { .. };
        assert(cloud_kube::lb_service("app", "web", svc, view) == 0);
        var assigned = cloud_kube::LBNodes { .. }; assert(cloud_kube::lb_include(assigned, "n"));
        var rows = str(inside);
        if mode != 0 { rows = if order == 1 { str(external[mode], ",", inside) } else { str(inside, ",", external[mode]) }; }
        let ok = cloud_kube::lb_addresses(str(node_head, rows, "]}}]}"), assigned, loopback == 1, view);
        let show = family >= 2 || (family == 1) == (mode == 2);
        let value = if loopback == 1 { "127.0.0.1" } else { selected[mode] };
        law(index, true, ok, if show { view.ingress.len == 1 && view.ingress[0][..] == value } else { view.ingress.len == 0 }); index += 1;
    } } } }
    for code in [200, 202, 409, 422, -3] { for owner in 2 { for value in 2 { for same in 2 {
        var want = cloud_kube::ServiceView { uid: if owner == 1 { "svc" } else { "other" }, .. };
        assert(cloud_kube::lb_insert(want, "10.0.0.1"));
        let response = str(svc_head, "Cluster\",\"ipFamilies\":[\"IPv4\"]},\"status\":{\"loadBalancer\":{\"ingress\":[{\"ip\":\"", if value == 1 { "10.0.0.1" } else { "10.0.0.2" }, "\"}]}}}");
        var actual = cloud_kube::ServiceView { uid: "old", .. };
        let rc = cloud_kube::lb_confirm("app", if same == 1 { "web" } else { "other" }, want, code, response, actual);
        let success = code == 200 && owner + value + same == 3;
        let expected = if success { 0 } else if code == 200 || code == 202 { -4 } else { code };
        let post = if success { actual.uid[..] == "svc" && actual.ingress.len == 1 && actual.ingress[0][..] == "10.0.0.1" } else { actual.uid[..] == "old" && actual.ingress.len == 0 };
        law(index, success, rc == 0, rc == expected && post); index += 1;
    } } } }
    for owner in ["abcdef12-good", "abcdef12-other", ""] { for right in 2 { for revision in ["7", ""] { for drift in 2 {
        let current = str("{\"kind\":\"DaemonSet\",\"apiVersion\":\"apps/v1\",\"metadata\":{\"name\":\"svclb-web-abcdef12\",\"namespace\":\"system\",\"uid\":\"ds1\",\"resourceVersion\":\"", revision, "\",\"annotations\":{\"kense.io/service-uid\":\"", owner, "\"},\"labels\":{\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"", if right == 1 { "app" } else { "foreign" }, "\"}},\"spec\":{\"template\":{\"spec\":{", if drift == 1 { "\"nodeSelector\":{\"zone\":\"x\"}" } else { "\"dnsPolicy\":\"ClusterFirst\"" }, "}}}}");
        var state = cloud_kube::DaemonState { uid: "old", revision: "oldrv", same: true };
        let rc = cloud_kube::ds_inspect("app", "web", "system", "abcdef12-good", "{\"spec\":{\"template\":{\"spec\":{}}}}", current, state);
        let valid = owner == "abcdef12-good" && right == 1 && revision == "7";
        let post = if valid { state.uid[..] == "ds1" && state.revision[..] == "7" && state.same == (drift == 0) } else { state.uid[..] == "old" && state.revision[..] == "oldrv" && state.same };
        law(index, valid, rc == 0, post); index += 1;
    } } } }
    for proto in ["TCP", "UDP", "bad"] { for local in 2 { for allocated in 2 { for enable in 2 {
        let svc = str("{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"app\",\"uid\":\"abcdef12-good\",\"resourceVersion\":\"7\"},\"spec\":{\"type\":\"LoadBalancer\",\"ipFamilies\":[\"IPv4\"],\"clusterIPs\":[\"10.0.0.5\"],\"externalTrafficPolicy\":\"", if local == 1 { "Local" } else { "Cluster" }, "\",\"ports\":[{\"port\":80,\"protocol\":\"", proto, "\"", if allocated == 1 { ",\"nodePort\":30080" } else { "" }, "}]}}");
        var doc = str("old");
        let rc = cloud_kube::ds_manifest("app", "web", "system", svc, enable == 1, "example.invalid/test", doc);
        let valid = proto != "bad" && (allocated == 1 || local == 0);
        let target = if local == 1 { "\"name\":\"DEST_PORT\",\"value\":\"30080\"" } else { "\"name\":\"DEST_PORT\",\"value\":\"80\"" };
        let post = if valid { find(doc, target) > 0 && (find(doc, "status.hostIPs") > 0) == (local == 1) && (find(doc, "\"nodeSelector\":") > 0) == (enable == 1) } else { doc == "old" };
        law(index, valid, rc == 0, post); index += 1;
    } } } }
    let prior_key = cloud_kube::LBKey { ns: "app", name: "web", uid: "abcdef12-old" };
    for code in [200, 202, 403, 404, 500, -1] { for owner in 2 { for right in 2 { for kind in ["LoadBalancer", "ClusterIP", "ExternalName", "NodePort"] {
        let doc = str("{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"", if right == 1 { "app" } else { "other" }, "\",\"resourceVersion\":\"5\",\"uid\":\"", if owner == 1 { "abcdef12-old" } else { "abcdef12-new" }, "\"},\"spec\":{\"type\":\"", kind, "\"}}");
        let rc = cloud_kube::lb_confirm_retired(prior_key, code, doc);
        let valid = code == 404 || (code == 200 && right == 1 && (owner == 0 || kind != "LoadBalancer"));
        let post = if code == 200 && right == 1 && owner == 1 && kind == "LoadBalancer" { rc == -15 } else if code == 202 || (code == 200 && right == 0) { rc == -4 } else { valid || rc == code };
        law(index, valid, rc == 0, post); index += 1;
    } } } }
    for same_ns in 2 { for same_name in 2 { for same_uid in 2 {
        var current = cloud_kube::LBInventory { .. };
        var key = cloud_kube::LBKey { ns: "app", name: "web", uid: "abcdef12-old" };
        if same_ns == 0 { key.ns = "other"; }
        if same_name == 0 { key.name = "different"; }
        if same_uid == 0 { key.uid = "abcdef12-new"; }
        current.keys.push(key);
        law(index, same_ns + same_name + same_uid < 3, cloud_kube::lb_retired(prior_key, current), current.keys.len == 1); index += 1;
    } } }
    for previous in [100, 30000, 60000, 9223372036854775807] { for status in [0, -1, 503] {
        let delay = cloud_kube::lb_delay(100, previous, status);
        let expected = if status == 0 { 100 } else if previous == 100 { 200 } else { 60000 };
        law(index, status == 0, delay == 100, delay == expected); index += 1;
    } }
    for lb in 2 { for foreign in 2 { for terminating in 2 { for page in 2 {
        let data = str("{\"kind\":\"ServiceList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"1\",\"continue\":\"", if page == 1 { "more" } else { "" }, "\"},\"items\":[{\"metadata\":{\"namespace\":\"app\",\"name\":\"web\",\"uid\":\"abcdef12-new\",\"resourceVersion\":\"2\"", if terminating == 1 { ",\"deletionTimestamp\":\"2026-01-02T00:00:00Z\"" } else { "" }, "},\"spec\":{\"type\":\"", if lb == 1 { "LoadBalancer" } else { "ClusterIP" }, "\"", if foreign == 1 { ",\"loadBalancerClass\":\"other\"" } else { "" }, "}}]}");
        var out = cloud_kube::LBInventory { .. }; out.keys.push(prior_key);
        let rc = cloud_kube::lb_inventory("app", "system", data, false, out);
        let selected = lb == 1 && foreign == 0 && terminating == 0;
        let post = if page == 1 { out.keys.len == 1 && out.keys[0].uid[..] == "abcdef12-old" } else if selected { out.keys.len == 1 && out.keys[0].uid[..] == "abcdef12-new" } else { out.keys.len == 0 };
        law(index, page == 0, rc == 0, post); index += 1;
    } } } }
    let kinds = ["Service", "Pod", "EndpointSlice", "DaemonSet", "Node"];
    for stream in 5 { for op in ["ADDED", "DELETED", "MODIFIED", "BOOKMARK"] { for local_ns in 2 { for version in [8, 9, 10] {
        let ns = if local_ns == 1 { "app" } else { "other" };
        let api = if stream == 3 { "apps/v1" } else if stream == 2 { "discovery.k8s.io/v1" } else { "v1" };
        let linked = stream == 1 || stream == 3;
        let origin = if stream == 4 { "" } else if linked { "system" } else { ns };
        let body = str("{\"type\":\"", op, "\",\"object\":{\"kind\":\"", kinds[stream], "\",\"apiVersion\":\"", api, "\",\"metadata\":{\"uid\":\"fixture\",\"resourceVersion\":\"", version, "\",\"namespace\":\"", origin, "\",\"name\":\"", if stream == 0 { "web" } else { "component" }, "\",\"labels\":{\"kubernetes.io/service-name\":\"web\",\"svccontroller.k3s.cattle.io/svcname\":\"web\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"", ns, "\"}}}}\n");
        var q = cloud_kube::LBQueue { reload: false, versions: [9; 5], .. };
        let rc = cloud_kube::lb_batch(q, stream, "app", "system", 200, body);
        let changed = version >= 9 && op != "BOOKMARK";
        let work = changed && local_ns == 1 && stream != 4;
        let jobs = if work { q.jobs.len == 1 && q.jobs[0].ns[..] == "app" && q.jobs[0].name[..] == "web" } else { q.jobs.len == 0 };
        let post = jobs && q.reload == (changed && stream == 4) && q.versions[stream] == max(9, version) && q.versions[(stream + 1) % 5] == 9;
        law(index, version >= 9, rc == 0, post); index += 1;
    } } } }
    let first = "{\"type\":\"MODIFIED\",\"object\":{\"kind\":\"Service\",\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"web\",\"namespace\":\"app\",\"uid\":\"a\",\"resourceVersion\":\"21\"}}}\n";
    for suffix in ["", "{", "broken\n", "{\"type\":\"ERROR\",\"object\":{\"code\":410}}\n", "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Service\",\"metadata\":{\"resourceVersion\":\"19\"}}}\n", first] {
        for status in [200, 410, 500] {
            var q = cloud_kube::LBQueue { reload: false, versions: [20; 5], .. };
            let rc = cloud_kube::lb_batch(q, 0, "app", "system", status, str(first, suffix));
            let accept = status == 200 && (suffix == "" || suffix == first);
            let post = if accept { q.jobs.len == 1 && q.versions[0] == 21 } else { q.jobs.len == 0 && q.versions[0] == 20 && (status == 200 || rc == status) };
            law(index, accept, rc == 0, post); index += 1;
        }
    }
    for same_ns in 2 { for same_name in 2 { for status in [0, 409, -4] {
        var q = cloud_kube::LBQueue { .. };
        assert(cloud_kube::lb_add(q, "app", "web") == 0);
        assert(cloud_kube::lb_done(q, 0, 100, status));
        assert(cloud_kube::lb_add(q, if same_ns == 1 { "app" } else { "other" }, if same_name == 1 { "web" } else { "backend" }) == 0);
        let match_key = same_name + same_ns == 2;
        let waiting = match_key && status != 0;
        let post = if status == 0 { q.jobs.len == 1 && q.jobs[0].delay == 0 } else { q.jobs.len == (if match_key { 1 } else { 2 }) && q.jobs[0].due == 350 && cloud_kube::lb_ready(q, 350) == 0 };
        law(index, !waiting, cloud_kube::lb_ready(q, 349) >= 0, post); index += 1;
    } } }
    for stream in [0, 3] {
        let head = if stream == 0 { "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"" } else { "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"" };
        var seed = cloud_kube::LBPages { .. };
        assert(cloud_kube::lb_page(seed, "app", "sys", stream, "", 200, str(head, "12\",\"continue\":\"p1\"},\"items\":[]}")) == 0);
        for code in [200, 403, 410, 503] { for rv in ["11", "12", "13"] { for next_token in ["", "p1", "p2", "a b"] { for same in 2 { for right in 2 {
            var state = seed;
            let body = str(head, rv, "\",\"continue\":\"", next_token, "\"},\"items\":[]}");
            let rc = cloud_kube::lb_page(state, if same == 1 { "app" } else { "other" }, "sys", stream, if right == 1 { "p1" } else { "wrong" }, code, body);
            let aligned = same + right == 2;
            let good = aligned && code == 200 && rv == "12" && (next_token == "" || next_token == "p2");
            let expected = if !aligned { -1 } else if code != 200 { code } else if good { 0 } else { -4 };
            let post = state.pages == (if good { 2 } else { 1 }) && state.version == 12 && state.expired == (aligned && code == 410) && state.complete == (good && next_token == "") && state.cursor[..] == (if good { next_token } else { "p1" }) && state.seen.len == (if good && next_token == "p2" { 2 } else { 1 });
            law(index, good, rc == 0, rc == expected && post); index += 1;
        } } } } }
    }
    let binding = cloud_kube::lb_binding("localhost", 6443, "test-ca", "uid", "app", "lb", "img", false);
    let outsider = cloud_kube::lb_binding("localhost", 6443, "test-ca", "other", "app", "lb", "img", false);
    for stream in 5 { for expired in 2 { for offset in [-100, 0, 150, 250, 59900, 72000] { for kind in 4 {
        var state = cloud_kube::LBProgress { stream: stream, seeded: 99900, .. };
        state.queue.versions = [10, 11, 12, 13, 14]; state.queue.reload = expired == 1;
        assert(cloud_kube::lb_add(state.queue, "app", "web") == 0);
        assert(cloud_kube::lb_add(state.queue, "app", "api") == 0);
        assert(cloud_kube::lb_done(state.queue, 0, 100000, 503));
        var wire = cloud_kube::lb_pack(state, binding, 1000000, 100000);
        assert(wire.len > 64);
        if kind == 2 { wire[wire.len - 1] = 88; }
        if kind == 3 { wire.pop(); }
        var actual = cloud_kube::LBProgress { stream: 7, seeded: 37, .. };
        let ok = cloud_kube::lb_unpack(wire, if kind == 1 { outsider[..] } else { binding[..] }, 1000000 + offset, 200000, actual);
        let reload = expired == 1 || offset < 0 || offset >= 59900;
        let wait = if offset <= 0 { 250 } else if offset == 150 { 100 } else { 0 };
        var post = actual.stream == 7 && actual.seeded == 37 && actual.queue.jobs.len == 0;
        if kind == 0 {
            post = actual.stream == stream && actual.queue.reload == reload && actual.queue.jobs.len == 2 && actual.queue.jobs[0].name[..] == "api" && actual.queue.jobs[1].name[..] == "web" && actual.queue.jobs[1].delay == 250 && actual.queue.jobs[1].due == 200000 + wait;
            for j in 5 { if actual.queue.versions[j] != 10 + j { post = false; } }
        }
        law(index, kind == 0, ok, post); index += 1;
    } } } }
    let slice_head = "{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSliceList\",\"metadata\":{\"resourceVersion\":\"5\"},\"items\":[{\"metadata\":{\"namespace\":\"app\",\"labels\":{\"kubernetes.io/service-name\":\"web\"}},\"endpoints\":";
    let ready = "[{\"nodeName\":\"worker1\",\"conditions\":{\"ready\":true},\"targetRef\":{\"kind\":\"Pod\"}}]";
    for value, i in ["null", "[]", ready, "{}", "false", "42", "\"x\""] {
        var hosts = cloud_kube::LBNodes { .. };
        let valid = cloud_kube::lb_endpoints("app", "web", str(slice_head, value, "}]}"), hosts);
        let post = if i == 2 { hosts.names.len == 1 && hosts.names[0][..] == "worker1" } else { hosts.names.len == 0 };
        law(index, i <= 2, valid, post); index += 1;
    }
}
fn fixture_node(name: const u8[:], version: const u8[:]) -> u8[>..] {
    return str("{\"metadata\":{\"name\":\"", name, "\",\"labels\":{\"node-role.kubernetes.io/control-plane\":\"true\"}},\"status\":{\"nodeInfo\":{\"kubeletVersion\":\"", version, "\"}}}");
}
fn stage_item(name: const u8[:], value: const u8[:]) -> u8[>..] {
    var text = str("{\"metadata\":{\"name\":\"", name, "\",\"labels\":{\"node-role.kubernetes.io/control-plane\":\"true\"}");
    if value.len > 0 { text.append(str(",\"annotations\":{\"k3s.io/encryption-config-hash\":\"", value, "\"}")); }
    text.append("}}"); return text;
}
fn addon_cases() {
    var index = 7869;
    let sum = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let gvks = ["", "/v1, Kind=ConfigMap", "apps/v1, Kind=DaemonSet;/v1, Kind=Service", "v1, Kind=Thing", "/v1, Kind=", "/v1, Kind=A;"];
    for ok in 2 { for prior in 2 { for fault in 4 { for i in 6 {
        let a = cloud_kube::Addon { name: "test", source: if fault == 1 { "other.yaml" } else { "test.yaml" }, uid: if fault == 2 { "" } else { "owner" }, revision: if fault == 3 { "" } else { "v1" }, annotations: prior == 1, .. };
        let patch = cloud_kube::addon_patch(a, "abc", gvks[i], ok == 1);
        let want = ok == 1 && fault == 0 && i < 3;
        let state = find(patch, sum) >= 0 && find(patch, "/metadata/uid") >= 0 && find(patch, "/metadata/resourceVersion") >= 0 && find(patch, "/spec/source") >= 0 && find(patch, "addon.k3s.cattle.io~1gvks") >= 0 && (find(patch, "/metadata/annotations\"") >= 0) == (prior == 0);
        law(index, want, patch.len > 0, a.checksum.len == 0 && (if want { state } else { patch.len == 0 })); index += 1;
    } } } }
    for i in 12 { for checksum in 2 { for ann in 2 {
        var body = str("{\"apiVersion\":\"", if i == 1 { "v1" } else { "k3s.cattle.io/v1" }, "\",\"kind\":\"", if i == 2 { "Other" } else { "Addon" }, "\",\"metadata\":{\"name\":\"", if i == 3 { "other" } else { "test" }, "\",\"namespace\":\"", if i == 4 { "default" } else { "kube-system" }, "\",\"uid\":\"", if i == 5 { "" } else { "owner" }, "\",\"resourceVersion\":\"", if i == 6 { "" } else { "v1" }, "\"");
        if ann == 1 { body.append(",\"annotations\":{\"addon.k3s.cattle.io/gvks\":\"/v1, Kind=ConfigMap\"}"); }
        if i == 7 { body.append(",\"deletionTimestamp\":\"now\""); }
        if i == 8 { body.append(",\"uid\":\"owner\""); }
        body.append(str("},\"spec\":{\"source\":\"", if i == 9 { "other" } else { "test.yaml" }, "\""));
        if i == 10 { body.append(",\"checksum\":\"short\""); }
        else if i == 11 { body.append(",\"checksum\":true"); }
        else if checksum == 1 { body.append(str(",\"checksum\":\"", sum, "\"")); }
        body.append("}}");
        var out = cloud_kube::Addon { name: "keep", uid: "old", .. };
        let rc = cloud_kube::addon_decode("test.yaml", body, out);
        let post = if i == 0 { out.uid[..] == "owner" && out.annotations == (ann == 1) && cloud_kube::addon_current(out, "abc") == (checksum == 1) } else { out.uid[..] == "old" && out.name[..] == "keep" };
        law(index, i == 0, rc, post); index += 1;
    } } }
    for fault in 8 { for drift in 4 {
        let a = cloud_kube::Addon { name: "test", source: "test.yaml", uid: "owner", revision: "v1", .. };
        let fields = ["{\"k\":\"v\"}", "{\"k\":\"changed\"}", "{\"k\":\"v\",\"extra\":\"x\"}", "{}"];
        let owner = str("{\"kind\":\"", if fault == 1 { "Node" } else { "Addon" }, "\",\"apiVersion\":\"", if fault == 2 { "v1" } else { "k3s.cattle.io/v1" }, "\",\"name\":\"", if fault == 3 { "other" } else { "test" }, "\",\"uid\":\"", if fault == 4 { "stale" } else { "owner" }, "\"}");
        let doc = str("{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"namespace\":\"", if fault == 5 { "default" } else { "kube-system" }, "\",\"name\":\"test\",\"uid\":\"map\",\"resourceVersion\":\"1\",\"ownerReferences\":[", if fault == 6 { "" } else { owner[..] }, if fault == 7 { ",{}" } else { "" }, "]},\"data\":", fields[drift], "}");
        var state = cloud_kube::AddonMap { uid: "old", .. };
        let got = cloud_kube::addon_map_inspect(a, doc, fields[0], state);
        law(index, fault == 0, got, if fault == 0 { state.uid[..] == "map" && state.same == (drift == 0) } else { state.uid[..] == "old" }); index += 1;
    } }
}
fn snapshot_cases() {
    var index = 8045;
    let elapsed = [-1, 0, 59, 60, 61, 86399, 86400, 86401];
    for remote in 2 { for failed in 2 { for complete in 2 { for absent in 2 { for explicit in 2 { for i in 8 {
        var record = cloud_kube::SnapshotRecord { registered: 10, failed_at: if failed == 1 { 10 } else { 0 }, .. };
        record.file.ready = failed == 0;
        if remote == 1 { record.file.bucket = "bucket"; }
        let expected = complete == 1 && absent == 1 && i != 0 && (explicit == 1 || (if failed == 1 { i >= 6 } else if remote == 1 { i >= 3 } else { true }));
        let got = cloud_kube::snapshot_expired(record, 10 + elapsed[i], complete == 1, absent == 1, explicit == 1);
        law(index, expected, got, record.registered == 10 && record.file.ready == (failed == 0)); index += 1;
    } } } } } }
    let quantities = ["1", "\"42\"", "\"5k\"", "\"3Mi\"", "\"9223372036854775807\"", "\"7Ei\"", "\"8Ei\"", "\"9223372036854775808\"", "-1", "\"1ii\"", "false", "0"];
    let sizes = [1, 42, 5000, 3145728, 9223372036854775807, 8070450532247928832, 0, 0, 0, 0, 0, 0];
    for issue in 8 { for i in 12 {
        let doc = str("{\"apiVersion\":\"k3s.cattle.io/v1\",\"kind\":\"ETCDSnapshotFile\",\"metadata\":{\"name\":\"local-test.db-", if issue == 1 { "000000" } else { "054669" }, "\",\"uid\":\"", if issue == 2 { "" } else { "id" }, "\",\"resourceVersion\":\"rv\",\"creationTimestamp\":\"2026-01-01T00:00:00Z\",\"labels\":{\"etcd.k3s.cattle.io/snapshot-storage-node\":\"", if issue == 3 { "s3" } else { "node.lab" }, "\"}", if issue == 4 { ",\"namespace\":\"test\"" } else { "" }, "},\"spec\":{\"snapshotName\":\"Test.db\",\"nodeName\":\"node.lab\",\"location\":\"file:///backup/", if issue == 5 { "other" } else { "Test.db" }, "\"},\"status\":{\"creationTime\":\"2026-01-01T00:00:00Z\",\"readyToUse\":", if issue == 6 { "null" } else { "true" }, ",\"size\":", quantities[i], if issue == 7 { ",\"error\":{\"time\":\"2026-01-01T00:00:00Z\"}" } else { "" }, "}}");
        var record = cloud_kube::SnapshotRecord { uid: "old", revision: "before", .. };
        let got = cloud_kube::snapshot_decode(doc, record);
        let want = issue == 0 && i < 6;
        let post = if want { record.uid[..] == "id" && record.file.size == sizes[i] && record.file.ready } else { record.uid[..] == "old" && record.revision[..] == "before" };
        law(index, want, got, post); index += 1;
    } }
}
fn disk_cases() {
    var index = 8397;
    let roots = ["/disk", "/disk/sub", "/disk-old", "/dis", "/other", "/disk/.metadata", "/disk/../remote", "/disk//sub"];
    for i in 8 { for foreign in 2 { for remote in 2 { for partial in 2 {
        let name = if partial == 1 { "snap.part" } else { "snap" };
        let uri = if remote == 1 { str("s3://bucket/", name) } else { str("file://", roots[i], "/", name) };
        let file = cloud_kube::SnapshotFile { file: name, node: if foreign == 1 { "node2" } else { "node1" }, location: uri, bucket: if remote == 1 { "bucket" } else { "" }, created: 1, size: 4, ready: true, .. };
        let want = i < 2 && foreign == 0 && remote == 0 && partial == 0;
        law(index, want, cloud_kube::snapshot_scope("/disk", "node1", file), file.location[..] == uri[..]); index += 1;
    } } } }
    let file = cloud_kube::SnapshotFile { file: "snap", node: "node1", location: "file:///disk/snap", created: 1, size: 4, ready: true, .. };
    let initial = cloud_kube::DiskSnapshot { file, 2, "{}" };
    let old = [initial];
    for flags in 64 {
        var item = initial;
        if (flags & 1) != 0 { item.file.node = "other"; }
        if (flags & 2) != 0 { item.file.location = "file:///other/snap"; }
        if (flags & 4) != 0 { item.file.size = 9; }
        if (flags & 8) != 0 { item.modified = 44; }
        if (flags & 16) != 0 { item.extra = ""; }
        let newer = [item];
        let count = if flags < 32 { 1 } else { 0 };
        let got = cloud_kube::snapshot_stable(old, newer[..count]);
        law(index, flags == 0, got, old[0].modified == 2 && old[0].file.size == 4); index += 1;
    }
    let values = ["eyJvcmlnaW4iOiJsZWdhY3kifQ==", "e30=", "bm90LWpzb24=", "eyJrIjoxfQ==", "??", ""];
    for issue in 6 { for i in 6 {
        let raw = str("{\"name\":\"", if issue == 1 { "other" } else { "snap" }, "\",\"nodeName\":\"", if issue == 2 { "other" } else { "node1" }, "\",\"location\":\"", if issue == 3 { "file:///other/snap" } else { "file:///disk/snap" }, "\",\"metadata\":\"", values[i], "\"", if issue == 4 { ",\"s3Config\":{}" } else if issue == 5 { ",\"name\":\"snap\"" } else { "" }, "}");
        var decoded = str("keep"); let got = cloud_kube::snapshot_legacy_entry(file, raw, decoded);
        let want = i < 2 && issue == 0;
        let expected = if !want { "keep" } else if i == 0 { "keep{\"origin\":\"legacy\"}" } else { "keep{}" };
        law(index, want, got, decoded[..] == expected); index += 1;
    } }
}
fn s3_snapshot_cases() {
    var index = 8561;
    // 64 observations: snapshot_s3_scope across bucket, prefix, sibling prefix, local file, and bad URI.
    let buckets = ["snaps", "other", "", "BAD_B"];
    let prefixes = ["prod", "prod-old", "", "prod/sub"];
    for bi in 4 { for pi in 4 { for mode in 4 {
        let b = buckets[bi];
        let p = prefixes[pi];
        let loc: u8[>..] = if mode == 0 {
            str("s3://", b, "/", p, if p.len > 0 { "/" } else { "" }, "snap-1")
        } else if mode == 1 {
            str("file:///disk/snap-1")
        } else if mode == 2 {
            str("s3://", b, "/wrong/snap-1")
        } else {
            str("s3://", b, "/", p, if p.len > 0 { "/" } else { "" }, "snap-1.zip")
        };
        let fname = if mode == 3 { "snap-1.zip" } else { "snap-1" };
        let f = cloud_kube::SnapshotFile {
            file:       fname, node: if mode == 1 { "node1" } else { "s3" }, location: loc,
            bucket:     if mode == 1 { "" } else { b }, prefix: if mode == 1 { "" } else { p },
            compressed: false, created: 100, size: 10, ready: true, ..
        };
        let want = bi == 0 && pi == 0 && mode == 0;
        let got = cloud_kube::snapshot_s3_scope("snaps", "prod", f);
        law(index, want, got, f.location[..] == loc[..]); index += 1;
    } } }

    // 64 observations: snapshot_s3_parse_secret across valid defaults, overrides, and faults.
    let timeouts = ["MW0=", "MzBz", "MHM=", "YmFk"]; // "1m", "30s", "0s", "bad"
    let rets = ["Mw==", "MA==", "LTE=", "bm90"]; // "3", "0", "-1", "not"
    for fault in 4 { for ti in 4 { for ri in 4 {
        let ns = if fault == 1 { "default" } else { "kube-system" };
        let bval = if fault == 2 { "" } else { "c25hcHM=" }; // "snaps"
        let folder = if fault == 3 { "Li4veA==" } else { "cHJvZA==" }; // "../x" vs "prod"
        let doc = str("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"namespace\":\"", ns, "\",\"name\":\"s3-cfg\"},\"data\":{\"etcd-s3-bucket\":\"", bval, "\",\"etcd-s3-folder\":\"", folder, "\",\"etcd-s3-timeout\":\"", timeouts[ti], "\",\"etcd-s3-retention\":\"", rets[ri], "\"}}");
        var cfg = cloud_kube::SnapshotS3Config { bucket: "keep", timeout_s: 77, .. };
        let got = cloud_kube::snapshot_s3_parse_secret("s3-cfg", doc, cfg);
        let want = fault == 0 && ti < 2 && ri < 2;
        let post = if want {
            cfg.bucket[..] == "snaps" && cfg.folder[..] == "prod" && cfg.timeout_s == (if ti == 0 { 60 } else { 30 }) && cfg.retention == (if ri == 0 { 3 } else { 0 })
        } else {
            cfg.bucket[..] == "keep" && cfg.timeout_s == 77
        };
        law(index, want, got, post); index += 1;
    } } }

    // 64 observations: snapshot_s3_append_ca_cm across data/binaryData, namespace, kind, bad base64.
    let data_vals = ["", "\"ca.pem\":\"Q0E=\"", "\"ca.pem\":\"\"", "\"ca.pem\":1"];
    let bin_vals = ["", "\"ca.der\":\"QUI=\"", "\"ca.der\":\"??\"", "\"ca.der\":\"\""];
    for wrong_meta in 4 { for di in 4 { for bi in 4 {
        let kind = if wrong_meta == 1 { "Secret" } else { "ConfigMap" };
        let ns = if wrong_meta == 2 { "default" } else { "kube-system" };
        let nm = if wrong_meta == 3 { "other" } else { "s3-ca" };
        var doc = str("{\"apiVersion\":\"v1\",\"kind\":\"", kind, "\",\"metadata\":{\"namespace\":\"", ns, "\",\"name\":\"", nm, "\"}");
        if di > 0 { doc.append(str(",\"data\":{", data_vals[di], "}")); }
        if bi > 0 { doc.append(str(",\"binaryData\":{", bin_vals[bi], "}")); }
        doc.push('}');
        var cfg = cloud_kube::SnapshotS3Config { ca_bundle: "P", .. };
        let got = cloud_kube::snapshot_s3_append_ca_cm("s3-ca", doc, cfg);
        let want = wrong_meta == 0 && di != 3 && bi != 2 && (di == 1 || bi == 1);
        let post = if want {
            let expected = if di == 1 && bi == 1 { "PQ0E=AB" } else if di == 1 { "PQ0E=" } else { "PAB" };
            cfg.ca_bundle[..] == expected
        } else {
            cfg.ca_bundle[..] == "P"
        };
        law(index, want, got, post); index += 1;
    } } }
}
fn bootstrap_cases() {
    var index = 8753;
    // 64 observations: bootstrap_secret_doc across id, secret, expiry/ttl priority, and groups.
    let ids = ["a1b2c3", "bad"];
    let secs = ["0123456789abcdef", "short"];
    let grps = ["", "system:bootstrappers:k3s:default-node-token", "system:masters", "system:bootstrappers:a,system:bootstrappers:a"];
    for ii in 2 { for si in 2 { for gi in 4 { for ti in 4 {
        let exp = if ti == 1 || ti == 3 { 1800000000 } else { 0 };
        let ttl = if ti >= 2 { 3600 } else { 0 };
        let bt = cloud_kube::BootstrapToken {
            id: ids[ii], secret: secs[si], expires: exp, auth_usage: true, sign_usage: ti % 2 == 1, groups: grps[gi], ..
        };
        let doc = cloud_kube::bootstrap_secret_doc(bt, 1700000000, ttl);
        let want = ii == 0 && si == 0 && gi < 2;
        let has_exp = find(doc, "\"expiration\":") >= 0;
        let post = if want {
            has_exp == (ti != 0) && find(doc, "\"bootstrap-token-a1b2c3\"") >= 0
        } else {
            doc.len == 0
        };
        law(index, want, doc.len > 0, post); index += 1;
    } } } }

    // 64 observations: bootstrap_secret_decode across type, namespace, name/id match, expiration, and groups.
    let exps = ["", "MjAyNi0xMi0xM1QwMDowMDowMFo=", "bm90LWEtZGF0ZQ==", "??"]; // "", "2026-12-13T00:00:00Z", "not-a-date", bad b64
    let extra_b64 = ["", "c3lzdGVtOmJvb3RzdHJhcHBlcnM6azNzOmRlZmF1bHQtbm9kZS10b2tlbg==", "c3lzdGVtOm1hc3RlcnM=", "c3lzdGVtOnNlcnZpY2VhY2NvdW50czprdWJlLXN5c3RlbQ=="];
    for fault in 4 { for ei in 4 { for gi in 4 {
        let kind_type = if fault == 1 { "Opaque" } else { "bootstrap.kubernetes.io/token" };
        let ns = if fault == 2 { "default" } else { "kube-system" };
        let sname = if fault == 3 { "bootstrap-token-ffffff" } else { "bootstrap-token-a1b2c3" };
        var doc = str("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"", kind_type, "\",\"metadata\":{\"namespace\":\"", ns, "\",\"name\":\"", sname, "\",\"uid\":\"u1\",\"resourceVersion\":\"1\"},\"data\":{\"token-id\":\"YTFiMmMz\",\"token-secret\":\"MDEyMzQ1Njc4OWFiY2RlZg==\",\"usage-bootstrap-authentication\":\"dHJ1ZQ==\"");
        if ei > 0 { doc.append(str(",\"expiration\":\"", exps[ei], "\"")); }
        if gi > 0 { doc.append(str(",\"auth-extra-groups\":\"", extra_b64[gi], "\"")); }
        doc.append("}}");
        var out = cloud_kube::BootstrapToken { id: "keepid", uid: "keepuid", .. };
        let got = cloud_kube::bootstrap_secret_decode(doc, out);
        let want = fault == 0 && ei < 2 && gi < 2;
        let post = if want {
            out.id[..] == "a1b2c3" && out.auth_usage && (out.expires > 0) == (ei == 1)
        } else {
            out.id[..] == "keepid" && out.uid[..] == "keepuid"
        };
        law(index, want, got, post); index += 1;
    } } }
}
fn dynamiclistener_cases() {
    var index = 8881;
    // 64 observations: dyn_plan_action across exists x static x expiring x allow_wildcard x prune_stale x max_sans_hit.
    for ex_i in 2 { for st_i in 2 { for exp_i in 2 { for wc_i in 2 { for pr_i in 2 { for cap_i in 2 {
        let exists = ex_i == 1;
        let is_static = st_i == 1;
        let expiring = exp_i == 1;
        let allow_wc = wc_i == 1;
        let prune = pr_i == 1;
        let max_sans = if cap_i == 1 { 2 } else { 10 };
        let cur = cloud_kube::DynCertSecret {
            ns:          "kube-system", name: "k3s-serving", uid: "u1", revision: "5",
            fingerprint: "SHA1=A9993E364706816ABA3E25717850C26C9CD0D89D",
            is_static:   is_static, sans: "localhost\nstale.local",
        };
        let allow = "localhost\n*.k3s.local";
        let req = "localhost\n*.k3s.local";
        var merged = str("");
        let got = cloud_kube::dyn_plan_action(exists, cur, req, allow, allow_wc, prune, max_sans, expiring, merged);
        var want_act: i64 = 0;
        if exists && is_static {
            want_act = 3;
        } else if !exists {
            want_act = 1;
        } else {
            let pruned_stale = prune;
            let added_wc = allow_wc && (prune || cap_i == 0);
            if expiring || pruned_stale || added_wc { want_act = 2; } else { want_act = 0; }
        }
        let has_wc = find(merged, "*.k3s.local") >= 0;
        let has_stale = find(merged, "stale.local") >= 0;
        var post = true;
        if want_act == 3 {
            post = merged.len == 0;
        } else {
            let exp_wc = allow_wc && (!exists || prune || cap_i == 0);
            let exp_stale = exists && !prune;
            post = has_wc == exp_wc && has_stale == exp_stale && find(merged, "localhost") >= 0;
        }
        law(index, true, got == want_act, post); index += 1;
    } } } } } }

    // 32 observations: dyn_secret_doc across ns, pem, fingerprint, sans, static/revision flags.
    let nss = ["kube-system", "BAD_NS"];
    let fps = ["SHA1=A9993E364706816ABA3E25717850C26C9CD0D89D", "MD5=BAD"];
    let sans_list = ["localhost\n*.example.com\n::1", "bad host"];
    for ni in 2 { for fi in 2 { for si in 2 { for pi in 4 {
        let meta = cloud_kube::DynCertSecret {
            ns:          nss[ni], name: "k3s-serving", uid: "",
            revision:    if pi == 1 { "42" } else { "" },
            fingerprint: fps[fi], is_static: pi == 2, sans: sans_list[si],
        };
        let crt = if pi == 3 { "" } else { "CRT" };
        let doc = cloud_kube::dyn_secret_doc(meta, crt, "KEY");
        let want = ni == 0 && fi == 0 && si == 0 && pi != 3;
        var post = true;
        if want {
            post = find(doc, "\"listener.cattle.io/cn-_.example.com-36b9f3\":\"*.example.com\"") >= 0
                && find(doc, "\"listener.cattle.io/cn-__1-f16284\":\"::1\"") >= 0
                && (find(doc, "\"listener.cattle.io/static\":\"true\"") >= 0) == (pi == 2)
                && (find(doc, "\"resourceVersion\":\"42\"") >= 0) == (pi == 1);
        } else {
            post = doc.len == 0;
        }
        law(index, want, doc.len > 0, post); index += 1;
    } } } }

    // 32 observations: dyn_secret_decode across type, static, fingerprint, cn annotation validity, and data fields.
    let types = ["kubernetes.io/tls", "Opaque"];
    let cns = ["\"listener.cattle.io/cn-localhost\":\"localhost\"", "\"listener.cattle.io/cn-bad\":\"bad host\""];
    let dats = ["\"tls.crt\":\"Q1JU\",\"tls.key\":\"S0VZ\"", "\"tls.crt\":\"Q1JU\"", "\"tls.crt\":\"??\",\"tls.key\":\"S0VZ\"", "\"tls.crt\":\"\",\"tls.key\":\"S0VZ\""];
    for ti in 2 { for ci in 2 { for di in 4 { for si in 2 {
        let st_ann = if si == 1 { ",\"listener.cattle.io/static\":\"true\"" } else { "" };
        let doc = str("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"", types[ti], "\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"k3s-serving\",\"uid\":\"u9\",\"resourceVersion\":\"7\",\"annotations\":{", cns[ci], ",\"listener.cattle.io/fingerprint\":\"SHA1=A9993E364706816ABA3E25717850C26C9CD0D89D\"", st_ann, "}},\"data\":{", dats[di], "}}");
        var m = cloud_kube::DynCertSecret { uid: "keepu", .. };
        var crt = str("keepc"); var key = str("keepk");
        let got = cloud_kube::dyn_secret_decode(doc, m, crt, key);
        let want = ti == 0 && ci == 0 && di == 0;
        let post = if want {
            m.uid[..] == "u9" && m.is_static == (si == 1) && crt[..] == "CRT" && key[..] == "KEY" && m.sans[..] == "localhost"
        } else {
            m.uid[..] == "keepu" && crt[..] == "keepc" && key[..] == "keepk"
        };
        law(index, want, got, post); index += 1;
    } } } }
}
