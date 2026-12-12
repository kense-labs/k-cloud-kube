namespace cloud_kube;
import std;
import net;
import json;
import .internal.node_stamp;
import .internal.node_civil;
import .internal.http_client;
import .internal.crypto_x509;
import .internal.crypto_tls;
import .internal.val;
struct Snapshot { names: u8[..253][32] = [""; 32], count: i64 = 0, version: u8[..255] = "" }
fn segment(s: const u8[:]) -> bool {
    if s.len < 1 || s.len > 253 || !ascii::is_alnum(s[0]) || !ascii::is_alnum(s[s.len - 1]) { return false; }
    for c in s { if !ascii::is_alnum(c) && c != '-' && c != '.' { return false; } }
    return find(s, "..") < 0;
}
fn kube_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc > 0 { return "service refused"; } if rc == -3 { return "timeout"; }
    if rc == -4 { return "invalid resource or identity"; } if rc == -6 { return "stale heartbeat"; } if rc == -5 { return "pagination required"; } return "transport or request error";
}
fn decode(code: i64, body: const u8[:], out: Snapshot&) -> i64 {
    if code != 200 { return if code == 0 { -1 } else { code }; }
    if body.len > 1048576 { return -4; }
    var p = val::Pool { .. }; let root, err = val::parse_json(p, body); if err.len > 0 || root < 0 { return -4; }
    let items = val::obj_get(p, root, "items"); if items < 0 || p.vals[items].kind != val::KIND_ARR { return -4; }
    let meta = val::obj_get(p, root, "metadata"); let version = val::obj_get_str(p, meta, "resourceVersion");
    if val::obj_get_str(p, meta, "continue").len > 0 { return -5; }
    let count = val::arr_len(p, items); if count > 32 || version.len > 255 { return -4; }
    var next = Snapshot { count: count, version: version, .. };
    for i in count {
        let item = val::arr_get(p, items, i); let name = val::obj_get_str(p, val::obj_get(p, item, "metadata"), "name");
        if !segment(name) { return -4; }
        for j in i { if next.names[j][..] == name { return -4; } }
        next.names[i] = name;
    }
    out = next; return 0;
}
// Consumes the connected socket on all paths.
fn list_resources(sock: i64, host: const u8[:], ns: const u8[:], kind: const u8[:], timeout_ms: i32, out: Snapshot&) -> i64 {
    if !segment(ns) || !segment(kind) { net::close(sock); return -1; }
    let target = str("/api/v1/namespaces/", ns, "/", kind);
    var bytes = str(""); let code = http_client::send(sock, host, target, 1048576, timeout_ms, bytes);
    return decode(code, bytes, out);
}

// Resource versions are opaque. Bind both objects to their original UIDs.
struct Node {
    name:  u8[..253] = "", machine: u8[..128] = "", uid: u8[..128] = "", version: u8[..255] = "",
    ready: i64       = 0, heartbeat: i64 = 0, transition: i64 = 0,
    lease: u8[..128] = "", revision: u8[..255] = "", renewed: i64 = 0, duration: i64 = 0,
}
fn node_name(s: const u8[:]) -> bool {
    if !segment(s) { return false; }
    for part in split(s, '.') {
        if part.len == 0 || part.len > 63 || part[0] == 45 || part[part.len - 1] == 45 { return false; }
        for ch in part { if !ascii::is_digit(ch) && !(ch >= 97 && ch <= 122) && ch != 45 { return false; } }
    }
    return true;
}
fn token(s: const u8[:], max: i64) -> bool {
    if s.len == 0 || s.len > max { return false; }
    for c in s { if !ascii::is_alnum(c) && c != '-' && c != '_' && c != '.' && c != ':' { return false; } }
    return true;
}
fn padded(dst: u8[>..]&, n: i64, size: i64) {
    let part = str(n);
    for j in part.len..size { dst.push(48); } dst.append(part);
}
fn timestamp(us: i64, precise: bool) -> u8[>..] {
    var d = node_civil::Date { .. }; let t = us / 1000000;
    if us <= 0 || node_civil::from_unix(t, d) != 0 { return str(""); }
    var dst = str(d.year, "-"); padded(dst, d.month, 2); dst.push(45); padded(dst, d.day, 2);
    dst.push(84); padded(dst, t / 3600 % 24, 2); dst.push(58); padded(dst, t / 60 % 60, 2);
    dst.push(58); padded(dst, t % 60, 2);
    if precise { dst.push(46); padded(dst, us % 1000000, 6); }
    dst.push(90); return dst;
}
fn micros(text: const u8[:]) -> i64 {
    let t, ns, ok = node_stamp::parse_timestamp(text);
    if !ok || t < 0 || ns % 1000 != 0 { return -1; }
    return t * 1000000 + ns / 1000;
}
fn object(n: json::Node?) -> bool {
    guard n else { return false; }
    match n.val { Obj => {}, _ => { return false; }, }
    var a = n.first; var count = 0;
    while a {
        count += 1; if count > 256 { return false; }
        var b = a.next; while b { if a.key == b.key { return false; } b .= b.next; }
        a .= a.next;
    }
    return true;
}
fn text_of(n: json::Node?, key: const u8[:]) -> const u8[:] {
    let text, ok = json::as_string(json::member(n, key)); return if ok { text } else { "" };
}
fn lease_fields(root: json::Node?, meta: json::Node?, n: Node&) -> bool {
    if text_of(meta, "namespace") != "kube-node-lease" || !token(n.uid, 128) { return false; }
    let refs = json::member(meta, "ownerReferences"); guard refs else { return false; }
    match refs.val { Arr => {}, _ => { return false; }, }
    let owner = refs.first; guard owner else { return false; }
    if owner.next || !object(owner) || text_of(owner, "apiVersion") != "v1" || text_of(owner, "kind") != "Node" { return false; }
    if text_of(owner, "name") != n.name[..] || text_of(owner, "uid") != n.uid[..] { return false; }
    let spec = json::member(root, "spec");
    if !object(spec) || text_of(spec, "holderIdentity") != n.name[..] { return false; }
    let seconds, ok = json::as_i64(json::member(spec, "leaseDurationSeconds"));
    let renewed = micros(text_of(spec, "renewTime"));
    if !ok || seconds < 1 || seconds > 86400 || renewed <= 0 || renewed < n.renewed { return false; }
    n.duration = seconds; n.renewed = renewed; return true;
}
fn node_fields(root: json::Node?, meta: json::Node?, n: Node&) -> bool {
    let annotations = json::member(meta, "annotations");
    if !object(annotations) || text_of(annotations, "kense.io/machine-id") != n.machine[..] { return false; }
    if json::member(meta, "namespace") { return false; }
    let status = json::member(root, "status");
    guard status else { return n.heartbeat == 0; }
    if !object(status) { return false; }
    let conditions = json::member(status, "conditions");
    guard conditions else { return n.heartbeat == 0; }
    match conditions.val { Arr => {}, _ => { return false; }, }
    var c = conditions.first; var found = false;
    while c {
        if !object(c) { return false; }
        if text_of(c, "type") == "Ready" {
            if found { return false; } found = true;
            let v = text_of(c, "status");
            let beat = micros(text_of(c, "lastHeartbeatTime")); let changed = micros(text_of(c, "lastTransitionTime"));
            if (v != "True" && v != "False" && v != "Unknown") || beat <= 0 || beat < n.heartbeat || changed <= 0 || changed < n.transition { return false; }
            n.ready = if v == "True" { 1 } else if v == "False" { 2 } else { 3 };
            n.heartbeat = beat; n.transition = changed;
        }
        c .= c.next;
    }
    return found || n.heartbeat == 0;
}
// Operations: read or register a Node, patch Ready, read or create a Lease, renew it.
fn accept_node(op: const u8[:], code: i64, body: const u8[:], now: i64, value: i64, n: Node&) -> i64 {
    let lease = op == "read-lease" || op == "create-lease" || op == "renew";
    let create = op == "register" || op == "create-lease";
    if !lease && op != "register" && op != "read-node" && op != "status" { return -1; }
    if !node_name(n.name) || !token(n.machine, 128) { return -1; }
    if code != (if create { 201 } else { 200 }) { return if code >= 300 || code < 0 { code } else { -4 }; }
    if body.len > 1048576 { return -2; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, error = json::parse(body, nodes, decoded);
    if error.len != 0 || !object(root) { return -4; }
    let meta = json::member(root, "metadata");
    if !object(meta) || text_of(meta, "name") != n.name[..] { return -4; }
    if json::member(meta, "deletionTimestamp") { return -4; }
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    if !token(uid, 128) || !token(rv, 255) { return -4; }
    var staged = n;
    if lease {
        if text_of(root, "apiVersion") != "coordination.k8s.io/v1" || text_of(root, "kind") != "Lease" { return -4; }
        if n.lease.len > 0 && uid != n.lease[..] { return -4; }
        if !lease_fields(root, meta, staged) { return -4; }
        if op != "read-lease" && (staged.renewed != now || staged.renewed <= n.renewed || staged.duration != value || rv == n.revision[..]) { return -4; }
        staged.lease = uid; staged.revision = rv;
    } else {
        if text_of(root, "apiVersion") != "v1" || text_of(root, "kind") != "Node" { return -4; }
        if n.uid.len > 0 && uid != n.uid[..] { return -4; }
        if !node_fields(root, meta, staged) { return -4; }
        if op == "status" {
            if staged.ready != value || staged.heartbeat != now || now <= n.heartbeat || rv == n.version[..] { return -4; }
            if staged.transition != (if value == n.ready { n.transition } else { now }) { return -4; }
        }
        staged.uid = uid; staged.version = rv;
    }
    n = staged; return 0;
}

fn node_rpc(fd: i64, host: const u8[:], op: const u8[:], now_us: i64, value: i64, timeout: i32, n: Node&) -> i64 {
    return dispatch_node(fd, host, op, now_us, value, timeout, false, "", "", "", 0, n);
}
fn node_mtls(fd: i64, host: const u8[:], op: const u8[:], now_us: i64, value: i64, timeout: i32, trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64, n: Node&) -> i64 {
    if fd <= 0 { return -1; }
    if !node_anchor(trust, utc) { net::close(fd); return -7; }
    return dispatch_node(fd, host, op, now_us, value, timeout, true, trust, leaf, seed, utc, n);
}
fn dispatch_node(fd: i64, host: const u8[:], op: const u8[:], now_us: i64, value: i64, timeout: i32, secure: bool, trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64, n: Node&) -> i64 {
    if fd <= 0 { return -1; }
    if !node_name(n.name) || !token(n.machine, 128) || timeout <= 0 || timeout > 60000 { net::close(fd); return -1; }
    let lease = op == "read-lease" || op == "create-lease" || op == "renew";
    let create = op == "register" || op == "create-lease";
    let patch = op == "status" || op == "renew";
    if !lease && !create && !patch && op != "read-node" { net::close(fd); return -1; }
    if (lease || patch) && (!token(n.uid, 128) || !token(n.version, 255)) { net::close(fd); return -1; }
    if (op == "register" && n.uid.len != 0) || (op == "create-lease" && n.lease.len != 0) { net::close(fd); return -1; }
    let path = str(if lease { "/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases" } else { "/api/v1/nodes" });
    var target = str(path); if !create { target.append(str("/", n.name)); }
    var body = str(""); var now = now_us;
    if op == "register" {
        body.append(str("{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":\"", n.name, "\",\"annotations\":{\"kense.io/machine-id\":\"", n.machine, "\"}}}"));
    } else if op == "status" {
        now = now_us / 1000000 * 1000000;
        if now <= n.heartbeat || now < n.transition || (value != 1 && value != 2) { net::close(fd); return -1; }
        let stamp = timestamp(now, false);
        let change = timestamp(if n.ready == value { n.transition } else { now }, false);
        if stamp.len == 0 || change.len == 0 { net::close(fd); return -1; }
        target.append("/status");
        body.append(str("{\"metadata\":{\"uid\":\"", n.uid, "\",\"resourceVersion\":\"", n.version, "\"},\"status\":{\"conditions\":[{\"type\":\"Ready\",\"status\":\"", if value == 1 { "True" } else { "False" }, "\",\"lastHeartbeatTime\":\"", stamp, "\",\"lastTransitionTime\":\"", change, "\",\"reason\":\"", if value == 1 { "KubeletReady" } else { "KubeletNotReady" }, "\"}]}}"));
    } else if op == "create-lease" || op == "renew" {
        let stamp = timestamp(now, true);
        if stamp.len == 0 || now <= n.renewed || value < 1 || value > 86400 { net::close(fd); return -1; }
        if create {
            body.append(str("{\"apiVersion\":\"coordination.k8s.io/v1\",\"kind\":\"Lease\",\"metadata\":{\"name\":\"", n.name, "\",\"namespace\":\"kube-node-lease\",\"ownerReferences\":[{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"name\":\"", n.name, "\",\"uid\":\"", n.uid, "\"}]}"));
        } else {
            if !token(n.lease, 128) || !token(n.revision, 255) { net::close(fd); return -1; }
            body.append(str("{\"metadata\":{\"uid\":\"", n.lease, "\",\"resourceVersion\":\"", n.revision, "\"}"));
        }
        body.append(str(",\"spec\":{\"holderIdentity\":\"", n.name, "\",\"leaseDurationSeconds\":", value, ",\"renewTime\":\"", stamp, "\"}}"));
    }
    let media = if op == "status" { "application/strategic-merge-patch+json" } else if patch { "application/merge-patch+json" } else { "application/json" };
    var reply = str("");
    let code = http_client::exchange(fd, host, if create { "POST" } else if patch { "PATCH" } else { "GET" }, target, media, body, 1048576, timeout, reply, secure, trust, leaf, seed, utc);
    return accept_node(op, code, reply, now, value, n);
}

fn endpoint(host: const u8[:], port: i32, op: const u8[:], now: i64, value: i64, ms: i32, n: Node&) -> i64 {
    return dial_node(host, port, op, now, value, ms, false, "", "", "", "", 0, n);
}
fn dial_node(host: const u8[:], port: i32, op: const u8[:], now: i64, value: i64, ms: i32, secure: bool, server: const u8[:], trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64, n: Node&) -> i64 {
    let fd = net::connect_tcp(host, port, ms); if fd <= 0 { return -1; }
    if secure { return node_mtls(fd, server, op, now, value, ms, trust, leaf, seed, utc, n); }
    let address = if contains(host, 58) { str("[", host, "]:", port) } else { str(host, ":", port) };
    return node_rpc(fd, address, op, now, value, ms, n);
}
// Recheck Node ownership before touching the Lease. A conflict starts a new read cycle.
// The input may be blank except for name and machine, or pin the last confirmed UIDs.
fn pulse(host: const u8[:], port: i32, ms: i32, now_us: i64, duration: i64, ready: i64, n: Node&) -> i64 {
    return cycle(host, port, ms, now_us, duration, ready, false, "", "", "", "", 0, n);
}
fn pulse_mtls(host: const u8[:], port: i32, ms: i32, now_us: i64, duration: i64, ready: i64, server: const u8[:], trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64, n: Node&) -> i64 {
    if server.len == 0 || !node_anchor(trust, utc) || leaf.len == 0 || leaf.len > 16000 || crypto_tls::client_scheme(seed) == 0 || utc <= 0 { return -7; }
    return cycle(host, port, ms, now_us, duration, ready, true, server, trust, leaf, seed, utc, n);
}
fn cycle(host: const u8[:], port: i32, ms: i32, now_us: i64, duration: i64, ready: i64, secure: bool, server: const u8[:], trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64, n: Node&) -> i64 {
    if host.len == 0 || host.len > 253 || port < 1 || port > 65535 || ms < 1 || ms > 60000 { return -1; }
    for c in host { if !ascii::is_alnum(c) && c != '.' && c != '-' && c != ':' { return -1; } }
    if !node_name(n.name) || !token(n.machine, 128) || duration < 1 || duration > 86400 || ready < 0 || ready > 2 || now_us <= n.renewed || timestamp(now_us, true).len == 0 { return -1; }
    var current = n;
    for retry in 3 {
        var rc = dial_node(host, port, "read-node", 0, 0, ms, secure, server, trust, leaf, seed, utc, current);
        if rc == 404 && current.uid.len == 0 {
            rc = dial_node(host, port, "register", 0, 0, ms, secure, server, trust, leaf, seed, utc, current);
            if rc == 409 { continue; }
        }
        if rc != 0 { return rc; }
        let read = dial_node(host, port, "read-lease", 0, 0, ms, secure, server, trust, leaf, seed, utc, current);
        if read != 0 && (read != 404 || current.lease.len > 0) { return read; }
        if current.renewed >= now_us { return -6; }
        if ready != 0 {
            let second = now_us / 1000000 * 1000000;
            if second < current.heartbeat || (second == current.heartbeat && current.ready != ready) { return -6; }
            if second > current.heartbeat {
                rc = dial_node(host, port, "status", now_us, ready, ms, secure, server, trust, leaf, seed, utc, current);
                if rc == 409 { continue; }
                if rc != 0 { return rc; }
            }
        }
        rc = dial_node(host, port, if read == 404 { "create-lease" } else { "renew" }, now_us, duration, ms, secure, server, trust, leaf, seed, utc, current);
        if rc == 409 { continue; }
        if rc != 0 { return rc; }
        n = current; return 0;
    }
    return 409;
}

// Only the configured CA is an anchor. Peer-supplied chains never enter here.
fn node_anchor(trust: const u8[:], utc: i64) -> bool {
    if !crypto_x509::valid_date(utc) { return false; }
    if trust.len == 32 { return true; }
    var anchor = crypto_x509::Certificate { .. };
    return crypto_x509::p256_cert(trust, utc, true, "", anchor);
}

// Caller owns the active identity. No persistent key storage or background renewal.
struct NodeIdentity {
    leaf: u8[..16000] = "", key: u8[..121] = "", generation: i64 = 0,
}
fn rotation_ready(active: const NodeIdentity&, candidate: const NodeIdentity&, n: const Node&) -> bool {
    if active.generation < 1 || candidate.generation <= active.generation { return false; }
    if active.leaf.len == 0 || candidate.leaf.len == 0 || active.leaf[..] == candidate.leaf[..] { return false; }
    if crypto_tls::client_scheme(candidate.key) == 0 { return false; }
    return token(n.uid, 128) && token(n.version, 255) && token(n.lease, 128) && token(n.revision, 255);
}
fn rotate_mtls(host: const u8[:], port: i32, ms: i32, now_us: i64, duration: i64, server: const u8[:], trust: const u8[:], utc: i64, candidate: const NodeIdentity&, active: NodeIdentity&, n: Node&) -> i64 {
    if !rotation_ready(active, candidate, n) { return -7; }
    var staged = n;
    // Both UIDs are pinned. The cycle must read the existing resources and
    // complete an authenticated, version-checked renewal before activation.
    let rc = pulse_mtls(host, port, ms, now_us, duration, 0, server, trust, candidate.leaf, candidate.key, utc, staged);
    if rc != 0 { return rc; }
    active = candidate;
    n = staged;
    return 0;
}
