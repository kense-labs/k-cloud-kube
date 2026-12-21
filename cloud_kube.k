namespace cloud_kube;
import .internal.kube_node_semver;
import std;
import os;
import base64;
import .internal.kube_join_pem;
import .internal.kube_digest_sha2;
import .internal.kube_net_ip;
import net;
import json;
import .internal.kube_node_stamp;
import .internal.kube_node_civil;
import .internal.kube_http_client;
import .internal.kube_crypto_x509;
import .internal.kube_crypto_tls;
import .internal.kube_storage_checkpoint;
import .internal.kube_val;
import .internal.kube_lb_yaml;
struct Snapshot { names: u8[..253][32] = [""; 32], count: i64 = 0, version: u8[..255] = "" }
fn segment(s: const u8[:]) -> bool {
    if s.len < 1 || s.len > 253 || !ascii::is_alnum(s[0]) || !ascii::is_alnum(s[s.len - 1]) { return false; }
    for c in s { if !ascii::is_alnum(c) && c != '-' && c != '.' { return false; } }
    return find(s, "..") < 0;
}
inline fn kube_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc > 0 { return "service refused"; } if rc == -3 { return "timeout"; }
    if rc == -4 { return "invalid resource or identity"; } if rc == -6 { return "stale heartbeat"; } if rc == -5 { return "pagination required"; } return "transport or request error";
}
fn decode(code: i64, body: const u8[:], out: Snapshot&) -> i64 {
    if code != 200 { return if code == 0 { -1 } else { code }; }
    if body.len > 1048576 { return -4; }
    var p = kube_val::Pool { .. }; let root, err = kube_val::parse_json(p, body); if err.len > 0 || root < 0 { return -4; }
    let items = kube_val::obj_get(p, root, "items"); if items < 0 || p.vals[items].kind != kube_val::KIND_ARR { return -4; }
    let meta = kube_val::obj_get(p, root, "metadata"); let version = kube_val::obj_get_str(p, meta, "resourceVersion");
    if kube_val::obj_get_str(p, meta, "continue").len > 0 { return -5; }
    let count = kube_val::arr_len(p, items); if count > 32 || version.len > 255 { return -4; }
    var next = Snapshot { count: count, version: version, .. };
    for i in count {
        let item = kube_val::arr_get(p, items, i); let name = kube_val::obj_get_str(p, kube_val::obj_get(p, item, "metadata"), "name");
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
    var bytes = str(""); let code = kube_http_client::send(sock, host, target, 1048576, timeout_ms, bytes);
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
inline fn padded(dst: u8[>..]&, n: i64, size: i64) {
    let part = str(n);
    for j in part.len..size { dst.push(48); } dst.append(part);
}
fn timestamp(us: i64, precise: bool) -> u8[>..] {
    var d = kube_node_civil::Date { .. }; let t = us / 1000000;
    if us <= 0 || kube_node_civil::from_unix(t, d) != 0 { return str(""); }
    var dst = str(d.year, "-"); padded(dst, d.month, 2); dst.push(45); padded(dst, d.day, 2);
    dst.push(84); padded(dst, t / 3600 % 24, 2); dst.push(58); padded(dst, t / 60 % 60, 2);
    dst.push(58); padded(dst, t % 60, 2);
    if precise { dst.push(46); padded(dst, us % 1000000, 6); }
    dst.push(90); return dst;
}
inline fn micros(text: const u8[:]) -> i64 {
    let t, ns, ok = kube_node_stamp::parse_timestamp(text);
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
inline fn text_of(n: json::Node?, key: const u8[:]) -> const u8[:] {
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

inline fn node_rpc(fd: i64, host: const u8[:], op: const u8[:], now_us: i64, value: i64, timeout: i32, n: Node&) -> i64 {
    return dispatch_node(fd, host, op, now_us, value, timeout, false, "", "", "", 0, n);
}
inline fn node_mtls(fd: i64, host: const u8[:], op: const u8[:], now_us: i64, value: i64, timeout: i32, trust: const u8[:], leaf: const u8[:], seed: const u8[:], utc: i64, n: Node&) -> i64 {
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
    let code = kube_http_client::exchange(fd, host, if create { "POST" } else if patch { "PATCH" } else { "GET" }, target, media, body, 1048576, timeout, reply, secure, trust, leaf, seed, utc);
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
    if server.len == 0 || !node_anchor(trust, utc) || leaf.len == 0 || leaf.len > 16000 || kube_crypto_tls::client_scheme(seed) == 0 || utc <= 0 { return -7; }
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
    if !kube_crypto_x509::valid_date(utc) { return false; }
    if trust.len == 32 { return true; }
    var anchor = kube_crypto_x509::Certificate { .. };
    return kube_crypto_x509::p256_cert(trust, utc, true, "", anchor);
}

// Caller owns the active identity. No persistent key storage or background renewal.
struct NodeIdentity {
    leaf: u8[..16000] = "", key: u8[..121] = "", generation: i64 = 0,
}
fn rotation_ready(active: const NodeIdentity&, candidate: const NodeIdentity&, n: const Node&) -> bool {
    if active.generation < 1 || candidate.generation <= active.generation { return false; }
    if active.leaf.len == 0 || candidate.leaf.len == 0 || active.leaf[..] == candidate.leaf[..] { return false; }
    if kube_crypto_tls::client_scheme(candidate.key) == 0 { return false; }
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

// Private key ownership stays with the caller. Only certificates and recovery
// metadata are journaled in a trusted directory dedicated to this node.
struct NodeJournal {
    cursor:  kube_storage_checkpoint::Cursor = kube_storage_checkpoint::Cursor { .. },
    node:    Node                            = Node { .. }, generation: i64 = 0, leaf: u8[..16000] = "",
    pending: u8[..16000]                     = "", target: i64 = 0, seconds: i64 = 0,
}
fn journal_valid(j: const NodeJournal&) -> bool {
    let n = j.node;
    if !node_name(n.name) || !token(n.machine, 128) || !token(n.uid, 128) || !token(n.version, 255) || !token(n.lease, 128) || !token(n.revision, 255) { return false; }
    if j.generation < 1 || j.leaf.len == 0 || n.renewed <= 0 || n.duration <= 0 || n.duration > 86400 { return false; }
    if j.pending.len == 0 { return j.target == 0 && j.seconds == 0; }
    return j.generation < 9223372036854775807 && j.leaf[..] != j.pending[..] && j.target > n.renewed && j.seconds > 0 && j.seconds <= 86400;
}
fn journal_bytes(j: const NodeJournal&) -> u8[>..] {
    let n = j.node;
    var buf = str("KNR1 ", n.name, " ", n.machine, " ", n.uid, " ", n.version, " ", n.lease, " ", n.revision, " ", n.renewed, " ", n.duration, " ", j.generation, " ", j.target, " ", j.seconds, " ", j.leaf.len, " ", j.pending.len, "\n");
    buf.append(j.leaf);
    buf.append(j.pending);
    return buf;
}
fn parse_journal(bytes: const u8[:], out: NodeJournal&) -> bool {
    let header, data, ok = split_once(bytes, 10);
    if !ok || header.len > 1600 { return false; }
    let parts = split(header, 32);
    if parts.len != 14 || parts[0] != "KNR1" || !node_name(parts[1]) || !token(parts[2], 128) || !token(parts[3], 128) || !token(parts[4], 255) || !token(parts[5], 128) || !token(parts[6], 255) { return false; }
    var values: i64[7] = [0; 7];
    for i in 7 {
        let text = parts[7 + i];
        let value, valid = parse_int(text);
        if !valid || value < 0 || str(value) != text { return false; }
        values[i] = value;
    }
    if values[5] > 16000 || values[6] > 16000 || values[5] + values[6] != data.len { return false; }
    var n = Node { parts[1], parts[2], parts[3], parts[4], .. };
    n.lease = parts[5]; n.revision = parts[6]; n.renewed = values[0]; n.duration = values[1];
    let j = NodeJournal { node: n, generation: values[2], leaf: data[..values[5]], pending: data[values[5]..], target: values[3], seconds: values[4], .. };
    if !journal_valid(j) { return false; }
    out = j;
    return true;
}
fn save_journal(root: const u8[:], next: NodeJournal&, out: NodeJournal&) -> i64 {
    if !journal_valid(next) { return -8; }
    let bytes = journal_bytes(next);
    let code = kube_storage_checkpoint::commit(root, next.cursor, bytes);
    if code != 0 { return if code == 5 { -9 } else { -8 }; }
    out = next;
    return 0;
}
fn start_journal(root: const u8[:], active: const NodeIdentity&, n: const Node&, out: NodeJournal&) -> i64 {
    if out.cursor.revision != 0 || active.leaf.len == 0 || kube_crypto_tls::client_scheme(active.key) == 0 { return -8; }
    var j = NodeJournal { node: n, generation: active.generation, leaf: active.leaf, .. };
    return save_journal(root, j, out);
}
fn reopen_journal(root: const u8[:], name: const u8[:], machine: const u8[:], floor: i64, out: NodeJournal&) -> i64 {
    var cursor = out.cursor;
    var bytes = str("");
    if floor < 1 || kube_storage_checkpoint::reopen(root, cursor, bytes) != 0 { return -8; }
    var staged = NodeJournal { .. };
    if !parse_journal(bytes, staged) || staged.node.name[..] != name || staged.node.machine[..] != machine || staged.generation < floor { return -8; }
    staged.cursor = cursor;
    out = staged;
    return 0;
}
fn prepare_renewal(root: const u8[:], fresh: const u8[:], target: i64, seconds: i64, state: NodeJournal&) -> i64 {
    if state.cursor.revision < 1 || state.pending.len != 0 || fresh.len == 0 || fresh.len > 16000 || timestamp(target, true).len == 0 { return -8; }
    var next = state;
    next.pending = fresh;
    next.target = target;
    next.seconds = seconds;
    return save_journal(root, next, state);
}
// A single writer reserves a unique renewal timestamp. No registration or
// creation is allowed during recovery. Conflicting remote progress stops replay.
fn recovery_action(j: const NodeJournal&, observed: const Node&) -> i64 {
    if !journal_valid(j) || j.pending.len == 0 { return -8; }
    let n = j.node;
    if n.name[..] != observed.name[..] || n.machine[..] != observed.machine[..] || n.uid[..] != observed.uid[..] || n.lease[..] != observed.lease[..] || !token(observed.revision, 255) { return -4; }
    if observed.revision[..] == n.revision[..] && observed.renewed == n.renewed && observed.duration == n.duration { return 1; }
    if observed.revision[..] != n.revision[..] && observed.renewed == j.target && observed.duration == j.seconds { return 0; }
    return 409;
}
fn recover_renewal(root: const u8[:], host: const u8[:], port: i32, ms: i32, server: const u8[:], trust: const u8[:], utc: i64, key: const u8[:], state: NodeJournal&) -> i64 {
    if !journal_valid(state) || state.cursor.revision == 0 || state.pending.len == 0 || port < 1 || port > 65535 || ms < 1 || ms > 60000 { return -8; }
    var current = state;
    if reopen_journal(root, state.node.name, state.node.machine, state.generation, current) != 0 || current.cursor.revision != state.cursor.revision { return -9; }
    var n = current.node;
    for op in ["read-node", "read-lease"] {
        let rc = dial_node(host, port, op, 0, 0, ms, true, server, trust, current.pending, key, utc, n);
        if rc != 0 { return rc; }
    }
    let action = recovery_action(current, n);
    if action == 1 {
        let rc = dial_node(host, port, "renew", current.target, current.seconds, ms, true, server, trust, current.pending, key, utc, n);
        if rc != 0 { return rc; }
    } else if action != 0 { return action; }
    if recovery_action(current, n) != 0 { return -4; }
    current.node = n;
    current.leaf = current.pending;
    current.pending = "";
    current.generation += 1;
    current.target = 0;
    current.seconds = 0;
    return save_journal(root, current, state);
}

// Empty-subject PKCS#10 profile generated by k-identity-mtls.
fn supervisor_csr(csr: const u8[:]) -> bool {
    if csr.len < 126 || csr.len > 190 || csr[..2] != "\x30\x81" || csr[2] != csr.len - 3 { return false; }
    let info = csr[3..103];
    if info[..33] != "\x30\x62\x02\x01\x00\x30\x00\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00" || info[98..] != "\xa0\x00" { return false; }
    if csr[103..116] != "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x03" || csr[116] != csr.len - 117 || csr[117] != 0 { return false; }
    return kube_crypto_x509::p256_verify(info[33..98], info, csr[118..]);
}
fn supervisor_fields(server: const u8[:], port: i32, node: const u8[:], ips: const u8[:], password: const u8[:], mode: const u8[:], credential: const u8[:]) -> bool {
    if !node_name(server) || port < 1 || port > 65535 || !node_name(node) || ips.len == 0 || ips.len > 79 || password.len != 32 { return false; }
    for c in password { if ascii::hex_value(c) < 0 { return false; } }
    let addresses = split(ips, 44);
    if addresses.len > 2 || ips[ips.len - 1] == 44 { return false; }
    var prior = 0;
    var bytes: u8[16] = [0; 16];
    for ip in addresses {
        let family = kube_net_ip::parse(ip, bytes);
        if family == 0 || family == prior { return false; }
        prior = family;
    }
    return supervisor_auth(mode, credential);
}
fn supervisor_auth(mode: const u8[:], credential: const u8[:]) -> bool {
    if mode == "mtls" { return credential.len == 0; }
    if mode == "basic" {
        if credential.len == 0 || credential.len > 1024 { return false; }
        for c in credential { if c < 33 || c > 126 { return false; } }
        return true;
    }
    if mode != "bearer" || credential.len != 23 || credential[6] != 46 { return false; }
    for i in credential.len {
        let c = credential[i];
        if i != 6 && !ascii::is_digit(c) && (c < 97 || c > 122) { return false; }
    }
    return true;
}
// Raw response is untrusted until accept_bundle or stage_renewal validates it.
fn supervisor_post(fd: i64, server: const u8[:], port: i32, ms: i32, trust: const u8[:], utc: i64, node: const u8[:], ips: const u8[:], password: const u8[:], mode: const u8[:], credential: const u8[:], leaf: const u8[:], key: const u8[:], csr: const u8[:], pem: u8[>..]&) -> i64 {
    if fd <= 0 { return -1; }
    defer net::close(fd);
    if ms < 1 || ms > 60000 || pem.len != 0 || !supervisor_fields(server, port, node, ips, password, mode, credential) || !supervisor_csr(csr) { return -1; }
    if !node_anchor(trust, utc) || (mode != "mtls" && (leaf.len != 0 || key.len != 0)) { return -7; }
    if !net::set_timeout(fd, ms, ms) { return -1; }
    var channel = kube_crypto_tls::Channel { .. };
    defer kube_crypto_tls::reset(channel);
    if mode == "mtls" {
        if !kube_crypto_tls::mutual(fd, server, trust, utc, leaf, key, channel) { return -7; }
    } else if !kube_crypto_tls::handshake(fd, server, trust, utc, channel) { return -7; }
    var req = str("POST /v1-k3s/client-kubelet.crt HTTP/1.1\r\nHost: ", server, ":", port, "\r\nConnection: close\r\n");
    append_auth(mode, credential, req);
    req.append(str("K3s-Node-Name: ", node, "\r\nK3s-Node-Password: ", password, "\r\nK3s-Node-IP: ", ips, "\r\nContent-Length: ", csr.len, "\r\n\r\n"));
    req.append(csr);
    if !kube_crypto_tls::send(fd, channel, req) { return -1; }
    var body = str("");
    let rc = kube_http_client::read_response(fd, true, channel, ms, 49152, body);
    kube_crypto_tls::shutdown(fd, channel);
    return supervisor_reply(rc, body, pem);
}
fn supervisor_reply(rc: i64, body: const u8[:], pem: u8[>..]&) -> i64 {
    if pem.len != 0 { return -1; }
    if rc != 200 { return if rc == 0 { -1 } else { rc }; }
    if body.len > 49152 || !starts_with(body, "-----BEGIN CERTIFICATE-----") || find(body, "PRIVATE KEY") >= 0 { return -4; }
    pem.append(body);
    return 0;
}

fn pin_format(pin: const u8[:]) -> bool {
    if pin.len != 64 { return false; }
    for c in pin { if !ascii::is_digit(c) && (c < 97 || c > 102) { return false; } }
    return true;
}
// Return the credential offset. Agent registration uses the node account.
fn join_offset(join: const u8[:]) -> i64 {
    if join.len < 70 || join.len > 1100 || join[..3] != "K10" || !pin_format(join[3..67]) || join[67..69] != "::" { return -1; }
    let tail = join[69..];
    if supervisor_auth("bearer", tail) { return 69; }
    let user, pass, ok = split_once(tail, 58);
    if !ok || (user != "node" && user != "server") || !supervisor_auth("basic", pass) { return -1; }
    return 70 + user.len;
}
fn pinned_ca(pem: const u8[:], pin: const u8[:], utc: i64, root: u8[>..]&) -> bool {
    if root.len != 0 || !pin_format(pin) || pem.len == 0 || pem.len > 49152 { return false; }
    var first = str("");
    let at = kube_join_pem::read_blocks(pem, 0, "CERTIFICATE", first);
    if at <= 0 { return false; }
    var ca = kube_crypto_x509::Certificate { .. };
    if !kube_crypto_x509::p256_cert(first, utc, true, "", ca) { return false; }
    if trim(pem[at..]).len == 0 {
        if kube_digest_sha2::sha256_hex(pem) != pin || !kube_crypto_x509::link_cert(first, ca, first, ca) { return false; }
        root.append(first);
        return true;
    }
    var last = str("");
    let end = kube_join_pem::read_blocks(pem, at, "CERTIFICATE", last);
    if end <= at || trim(pem[end..]).len != 0 || first[..] == last[..] || kube_digest_sha2::sha256_hex(last) != pin { return false; }
    var issuer = kube_crypto_x509::Certificate { .. };
    if !kube_crypto_x509::p256_cert(last, utc, true, "", issuer) || issuer.depth < 1 || !kube_crypto_x509::link_cert(last, issuer, last, issuer) || !kube_crypto_x509::link_cert(first, ca, last, issuer) { return false; }
    root.append(last);
    return true;
}
fn bootstrap_ca(fd: i64, server: const u8[:], port: i32, ms: i32, pin: const u8[:], utc: i64, anchor: u8[>..]&) -> i64 {
    if fd <= 0 { return -1; }
    defer net::close(fd);
    if anchor.len != 0 || !pin_format(pin) || !node_name(server) || port < 1 || port > 65535 || ms < 1 || ms > 60000 || !net::set_timeout(fd, ms, ms) { return -1; }
    var channel = kube_crypto_tls::Channel { .. };
    defer kube_crypto_tls::reset(channel);
    var chain = str("");
    if !kube_crypto_tls::negotiate_impl(fd, server, "", utc, "", "", channel, true, chain) { return -7; }
    let request = str("GET /cacerts HTTP/1.1\r\nHost: ", server, ":", port, "\r\nConnection: close\r\n\r\n");
    if !kube_crypto_tls::send(fd, channel, request) { return -1; }
    var body = str("");
    let rc = kube_http_client::read_response(fd, true, channel, ms, 49152, body);
    kube_crypto_tls::shutdown(fd, channel);
    if rc != 200 { return rc; }
    var staged = str("");
    var point: u8[65] = [0; 65];
    if !pinned_ca(body, pin, utc, staged) || !kube_crypto_tls::server_path(chain, staged, server, utc, 0x0403, point) { return -7; }
    anchor.append(staged);
    return 0;
}
fn join_supervisor(host: const u8[:], server: const u8[:], port: i32, ms: i32, utc: i64, node: const u8[:], ips: const u8[:], password: const u8[:], join: const u8[:], csr: const u8[:], trust: u8[>..]&, pem: u8[>..]&) -> i64 {
    let offset = join_offset(join);
    if offset < 0 || ms < 1 || ms > 60000 || host.len == 0 || trust.len != 0 || pem.len != 0 || !supervisor_csr(csr) { return -1; }
    let mode = if offset == 69 { "bearer" } else { "basic" };
    let credential = join[offset..];
    if !supervisor_fields(server, port, node, ips, password, mode, credential) { return -1; }
    var root = str("");
    let rc = bootstrap_ca(net::connect_tcp(host, port, ms), server, port, ms, join[3..67], utc, root);
    if rc != 0 { return rc; }
    let code = supervisor_post(net::connect_tcp(host, port, ms), server, port, ms, root, utc, node, ips, password, mode, credential, "", "", csr, pem);
    if code != 0 { return code; }
    trust.append(root);
    return 0;
}

fn append_auth(mode: const u8[:], credential: const u8[:], req: u8[>..]&) {
    if mode == "basic" {
        var encoded = str("");
        base64::encode(encoded, str("node:", credential));
        req.append(str("Authorization: Basic ", encoded, "\r\n"));
    } else if mode == "bearer" { req.append(str("Authorization: Bearer ", credential, "\r\n")); }
}

struct AgentControl {
    https: i32      = 0, supervisor: i32 = 0, domain: u8[..253] = "", dns: u8[..79] = "",
    pods:  u8[..87] = "", services: u8[..87] = "", first_port: i64 = 0, last_port: i64 = 0, policy: bool = true,
}
struct AgentBootstrap {
    control: AgentControl = AgentControl { .. }, server_ca: u8[..16384] = "", client_ca: u8[..16384] = "",
}
fn api_port(control: const AgentControl&, connected: i32) -> i32 {
    if connected < 1 || connected > 65535 || control.https < 1 || control.https > 65535 || control.supervisor < 1 || control.supervisor > 65535 { return 0; }
    return if control.https == control.supervisor { connected } else { control.https };
}
fn present(item: json::Node?) -> bool {
    guard item else { return false; }
    match item.val { Null => { return false; }, _ => {}, }
    return true;
}
fn agent_cidr(item: json::Node?, out: u8[>..]&) -> i64 {
    if !object(item) { return 0; }
    let ip = text_of(item, "IP");
    let encoded = text_of(item, "Mask");
    if ip.len > 39 || encoded.len > 24 { return 0; }
    var addr: u8[16] = [0; 16];
    let size = kube_net_ip::parse(ip, addr);
    var mask = str("");
    if size == 0 || !base64::decode(mask, encoded) || mask.len != size { return 0; }
    var canonical = str("");
    base64::encode(canonical, mask);
    if canonical[..] != encoded { return 0; }
    var prefix = 0;
    for i in size * 8 {
        let bit = (128 >> (i % 8)) as u8;
        if (mask[i / 8] & bit) != 0 {
            if i != prefix { return 0; }
            prefix += 1;
        } else if (addr[i / 8] & bit) != 0 { return 0; }
    }
    out.append(str(ip, "/", prefix));
    return size;
}
fn agent_ranges(root: json::Node?, singular: const u8[:], plural: const u8[:], required: bool, out: u8[>..]&) -> bool {
    let one = json::member(root, singular);
    let many = json::member(root, plural);
    if !present(one) { return !required && !present(many); }
    var primary = str("");
    let family = agent_cidr(one, primary);
    if family == 0 { return false; }
    if present(many) {
        guard many else { return false; }
        match many.val { Arr => {}, _ => { return false; }, }
        let first = many.first; guard first else { return false; }
        var check = str("");
        if agent_cidr(first, check) != family || check[..] != primary[..] { return false; }
        let next = first.next;
        if next {
            var secondary = str("");
            let other = agent_cidr(next, secondary);
            if next.next || other == 0 || other == family { return false; }
            primary.append(str(",", secondary));
        }
    }
    out.append(primary);
    return true;
}
fn agent_network(root: json::Node?, state: AgentControl&) -> bool {
    let flag = json::member(root, "DisableNPC");
    var enabled = true;
    if flag {
        let disabled, valid = json::as_bool(flag);
        if !valid { return false; }
        enabled = !disabled;
    }
    var pods = str("");
    var services = str("");
    if !agent_ranges(root, "ClusterIPRange", "ClusterIPRanges", true, pods) || !agent_ranges(root, "ServiceIPRange", "ServiceIPRanges", enabled, services) { return false; }
    let ports = json::member(root, "ServiceNodePortRange");
    var first = 0;
    var last = 0;
    if present(ports) {
        if !object(ports) { return false; }
        let start, ok = json::as_i64(json::member(ports, "Base"));
        let size, valid = json::as_i64(json::member(ports, "Size"));
        if !ok || !valid || start < 1 || start > 65535 || size < 1 || size > 65536 - start { return false; }
        first = start;
        last = start + size - 1;
    } else if enabled { return false; }
    state.policy = enabled;
    state.pods = pods;
    state.services = services;
    state.first_port = first;
    state.last_port = last;
    return true;
}
fn agent_control(body: u8[:], out: AgentControl&) -> bool {
    if body.len == 0 || body.len > 262144 { return false; }
    var nodes: json::Node[>..] = [];
    var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !object(root) { return false; }
    let https, a = json::as_i64(json::member(root, "HTTPSPort"));
    let supervisor, b = json::as_i64(json::member(root, "SupervisorPort"));
    if !a || !b || https < 1 || https > 65535 || supervisor < 1 || supervisor > 65535 { return false; }
    let domain = text_of(root, "ClusterDomain");
    let primary = text_of(root, "ClusterDNS");
    if !node_name(domain) || primary.len == 0 || primary.len > 39 { return false; }
    var addr: u8[16] = [0; 16];
    let family = kube_net_ip::parse(primary, addr);
    if family == 0 { return false; }
    var ips = str(primary);
    let list = json::member(root, "ClusterDNSs");
    if list {
        match list.val { Arr => {}, _ => { return false; }, }
        let first = list.first; guard first else { return false; }
        let value, ok = json::as_string(first);
        if !ok || value != primary { return false; }
        let next = first.next;
        if next {
            let second, valid = json::as_string(next);
            if !valid || next.next || second.len > 39 { return false; }
            let other = kube_net_ip::parse(second, addr);
            if other == 0 || other == family { return false; }
            ips.append(str(",", second));
        }
    }
    var staged = AgentControl { https as i32, supervisor as i32, domain, ips, .. };
    if !agent_network(root, staged) { return false; }
    out = staged;
    return true;
}
fn agent_get(host: const u8[:], server: const u8[:], port: i32, ms: i32, utc: i64, root: const u8[:], mode: const u8[:], credential: const u8[:], file: const u8[:], out: u8[>..]&) -> i64 {
    if file != "config" && file != "client-ca.crt" && file != "server-ca.crt" { return -1; }
    if host.len == 0 || !node_name(server) || port < 1 || port > 65535 || ms < 1 || ms > 60000 || mode == "mtls" || !supervisor_auth(mode, credential) || out.len != 0 || !node_anchor(root, utc) { return -1; }
    let fd = net::connect_tcp(host, port, ms);
    if fd <= 0 { return -1; }
    defer net::close(fd);
    if !net::set_timeout(fd, ms, ms) { return -1; }
    var channel = kube_crypto_tls::Channel { .. };
    defer kube_crypto_tls::reset(channel);
    if !kube_crypto_tls::handshake(fd, server, root, utc, channel) { return -7; }
    var req = str("GET /v1-k3s/", file, " HTTP/1.1\r\nHost: ", server, ":", port, "\r\nConnection: close\r\n");
    append_auth(mode, credential, req);
    req.append("\r\n");
    if !kube_crypto_tls::send(fd, channel, req) { return -1; }
    var body = str("");
    let limit = if file == "config" { 262144 } else { 49152 };
    let rc = kube_http_client::read_response(fd, true, channel, ms, limit, body);
    kube_crypto_tls::shutdown(fd, channel);
    if rc != 200 { return rc; }
    out.append(body);
    return 0;
}
fn client_anchor(pem: const u8[:], utc: i64, der: u8[>..]&) -> bool {
    if pem.len > 49152 || der.len != 0 { return false; }
    var raw = str("");
    let end = kube_join_pem::read_blocks(pem, 0, "CERTIFICATE", raw);
    if end <= 0 || trim(pem[end..]).len != 0 { return false; }
    var ca = kube_crypto_x509::Certificate { .. };
    if !kube_crypto_x509::p256_cert(raw, utc, true, "", ca) || !kube_crypto_x509::link_cert(raw, ca, raw, ca) { return false; }
    der.append(raw);
    return true;
}
// Only return a candidate. The caller must validate the issued node identity
// against client_ca and its own key before replacing any live credentials.
fn agent_join(host: const u8[:], server: const u8[:], port: i32, ms: i32, utc: i64, node: const u8[:], ips: const u8[:], password: const u8[:], join: const u8[:], csr: const u8[:], candidate: AgentBootstrap&, pem: u8[>..]&) -> i64 {
    let offset = join_offset(join);
    if offset < 0 || ms < 1 || ms > 60000 || host.len == 0 || pem.len != 0 || !supervisor_csr(csr) { return -1; }
    let mode = if offset == 69 { "bearer" } else { "basic" };
    let credential = join[offset..];
    if !supervisor_fields(server, port, node, ips, password, mode, credential) { return -1; }
    var root = str("");
    let pin = join[3..67];
    let rc = bootstrap_ca(net::connect_tcp(host, port, ms), server, port, ms, pin, utc, root);
    if rc != 0 { return rc; }
    var control = AgentControl { .. };
    var client = str("");
    for file in ["config", "client-ca.crt", "server-ca.crt"] {
        var body = str("");
        let status = agent_get(host, server, port, ms, utc, root, mode, credential, file, body);
        if status != 0 { return status; }
        if file == "config" {
            if !agent_control(body, control) { return -4; }
        } else if file == "client-ca.crt" {
            if !client_anchor(body, utc, client) { return -7; }
        } else {
            var checked = str("");
            if !pinned_ca(body, pin, utc, checked) || checked[..] != root[..] { return -7; }
        }
    }
    let code = supervisor_post(net::connect_tcp(host, port, ms), server, port, ms, root, utc, node, ips, password, mode, credential, "", "", csr, pem);
    if code != 0 { return code; }
    candidate = AgentBootstrap { control, root, client };
    return 0;
}

// Complete finite NodeList or one server-bounded watch response. The consumer
// validates the JSON stream and commits its resourceVersion with its snapshot.
fn node_query(cursor: const u8[:], seconds: i64) -> u8[>..] {
    if seconds == 0 && cursor.len == 0 { return str("/api/v1/nodes"); }
    if seconds < 1 || seconds > 30 || cursor.len < 1 || cursor.len > 255 { return str(""); }
    let hex = "0123456789ABCDEF";
    var path = str("/api/v1/nodes?watch=true&allowWatchBookmarks=true&timeoutSeconds=", seconds, "&resourceVersion=");
    for c in cursor {
        if c < 33 || c > 126 { return str(""); }
        if ascii::is_alnum(c) || c == 45 || c == 46 || c == 95 || c == 126 { path.push(c); }
        else { path.push(37); path.push(hex[c >> 4]); path.push(hex[c & 15]); }
    }
    return path;
}
fn node_feed(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, cursor: const u8[:], seconds: i64, body: u8[>..]&) -> i64 {
    if fd <= 0 { return -1; }
    let path = node_query(cursor, seconds);
    if path.len == 0 || !node_name(server) || ms <= seconds * 1000 || ms > 60000 || body.len != 0 { net::close(fd); return -1; }
    if !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { net::close(fd); return -7; }
    var tmp = str("");
    let status = kube_http_client::exchange(fd, server, "GET", path, "", "", 1048576, ms, tmp, true, trust, identity.leaf, identity.key, utc);
    if status == 200 { body.append(tmp); }
    return status;
}

// One owner per endpoint and identity. The consumer acknowledges a batch only
// after its candidate snapshot has been validated and applied.
struct NodeFeed {
    cursor:   u8[..255] = "", ticket: i64 = 0, pending: bool = false,
    relist:   bool      = true, stopped: bool = false, failures: i64 = 0,
    ready_ms: i64       = 0, started_ms: i64 = 0,
}
fn begin_feed(now: i64, state: NodeFeed&) -> i64 {
    if state.stopped || state.pending || now < state.ready_ms || now < 0 || state.ticket == 9223372036854775807 { return 0; }
    state.ticket += 1;
    state.started_ms = now;
    state.pending = true;
    return state.ticket;
}
// Result 0 committed, 1 retry, 2 relist, 3 stopped, 4 stale or invalid completion.
// A watch ERROR object with code 410 must be passed as status 410 as well.
fn finish_feed(ticket: i64, now: i64, status: i64, applied: const u8[:], state: NodeFeed&) -> i64 {
    if !state.pending || ticket != state.ticket || now < state.started_ms || (status != 200 && applied.len != 0) { return 4; }
    state.pending = false;
    state.ready_ms = now;
    if status == 200 && node_query(applied, 1).len > 0 {
        state.cursor = applied;
        state.relist = false;
        state.failures = 0;
        return 0;
    }
    let refresh = status == 410 || status == 200;
    if refresh { state.relist = true; }
    if !refresh && status != -1 && status != -3 && status != -7 && status != 408 && status != 429 && (status < 500 || status > 599) {
        state.stopped = true;
        return 3;
    }
    if state.failures < 7 { state.failures += 1; }
    var wait = 100;
    for i in 1..state.failures { wait *= 2; }
    if state.cursor.len > 0 && (status == -1 || status == -3 || status == -7) && wait < 1000 { wait = 1000; }
    if now > 9223372036854775807 - wait { state.stopped = true; return 3; }
    state.ready_ms = now + wait;
    return if refresh { 2 } else { 1 };
}
fn fetch_nodes(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, seconds: i64, ticket: i64, state: const NodeFeed&, body: u8[>..]&) -> i64 {
    if !state.pending || ticket != state.ticket || host.len == 0 || port < 1 || port > 65535 || seconds < 1 || seconds > 30 || ms <= seconds * 1000 || ms > 60000 || body.len != 0 { return -4; }
    let fd = net::connect_tcp(host, port, ms);
    return node_feed(fd, server, ms, trust, utc, identity, if state.relist { "" } else { state.cursor[..] }, if state.relist { 0 } else { seconds }, body);
}

struct VersionReport {
    checked: i64 = 0, failed: u8[..253] = "", revision: u8[..255] = "",
}
// The server selects control-plane=true. Never approve a partial page.
fn control_versions(body: const u8[:], report: VersionReport&) -> i64 {
    if body.len > 1048576 { return -4; }
    var nodes: json::Node[>..] = [];
    var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !object(root) || text_of(root, "kind") != "NodeList" || text_of(root, "apiVersion") != "v1" { return -4; }
    let meta = json::member(root, "metadata");
    let rv = text_of(meta, "resourceVersion");
    if !object(meta) || !token(rv, 255) { return -4; }
    if json::member(meta, "continue") {
        let cursor, ok = json::as_string(json::member(meta, "continue"));
        if !ok || cursor.len > 0 { return -4; }
    }
    let items = json::member(root, "items"); guard items else { return -4; }
    match items.val { Arr => {}, _ => { return -4; }, }
    var staged = VersionReport { .. };
    staged.revision = rv;
    var item = items.first;
    while item {
        let info = json::member(item, "metadata");
        let name = text_of(info, "name");
        let labels = json::member(info, "labels");
        if !object(item) || !object(info) || !node_name(name) || name.len > 253 || !object(labels) || text_of(labels, "node-role.kubernetes.io/control-plane") != "true" { return -4; }
        let status = json::member(item, "status");
        let node = json::member(status, "nodeInfo");
        if !object(status) || !object(node) { return -4; }
        let c = kube_node_semver::compare_tolerant(text_of(node, "kubeletVersion"), "1.28.0");
        staged.checked += 1;
        if c < 0 {
            staged.failed = name;
            report = staged;
            return c;
        }
        item .= item.next;
    }
    report = staged;
    return 0;
}
fn check_control_versions(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, report: VersionReport&) -> i64 {
    if fd <= 0 { return -5; }
    if !node_name(server) || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { net::close(fd); return -7; }
    var body = str("");
    let path = "/api/v1/nodes?labelSelector=node-role.kubernetes.io%2Fcontrol-plane%3Dtrue";
    let status = kube_http_client::exchange(fd, server, "GET", path, "", "", 1048576, ms, body, true, trust, identity.leaf, identity.key, utc);
    if status != 200 { return -5; }
    return control_versions(body, report);
}

// Publish a complete, successful text scrape. Preserve the previous body on retry.
fn commit_metrics(status: i64, body: const u8[:], limit: i64, out: u8[>..]&) -> i64 {
    if status == -2 || limit < 0 || limit > 8388608 || body.len > limit { return -2; }
    if status != 200 { return -5; }
    if body.len == 0 || body[body.len - 1] != 10 { return -4; }
    out = str(body);
    return 0;
}

fn scrape_metrics(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, limit: i64, out: u8[>..]&) -> i64 {
    if fd <= 0 { return -5; }
    if limit < 0 || limit > 8388608 { net::close(fd); return -2; }
    if !node_name(server) || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { net::close(fd); return -7; }
    var body = str("");
    let status = kube_http_client::exchange(fd, server, "GET", "/metrics", "", "", limit, ms, body, true, trust, identity.leaf, identity.key, utc);
    return commit_metrics(status, body, limit, out);
}

// A batch edits unique string keys in the two Node metadata maps.
struct MetadataEdit { labels: bool, key: const u8[:], value: const u8[:], remove: bool }
fn metadata_component(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 63 || !ascii::is_alnum(s[0]) || !ascii::is_alnum(s[s.len - 1]) { return false; }
    for c in s { if !ascii::is_alnum(c) && c != '-' && c != '_' && c != '.' { return false; } }
    return true;
}
fn metadata_key(s: const u8[:]) -> bool {
    if s.len > 317 { return false; }
    let slash = find(s, "/");
    if slash < 0 { return metadata_component(s); }
    return node_name(s[..slash]) && metadata_component(s[slash + 1..]);
}
fn metadata_text(s: const u8[:]) -> bool {
    var canonical = str("");
    each_utf8(s) { cp => push_utf8(canonical, cp); }
    return canonical[..] == s;
}
fn valid_edits(edits: const MetadataEdit[:]) -> bool {
    if edits.len > 64 { return false; }
    for i in edits.len {
        let e = edits[i];
        if !metadata_key(e.key) || e.value.len > 16384 || (e.remove && e.value.len != 0) { return false; }
        if e.labels && e.value.len > 0 && !metadata_component(e.value) { return false; }
        if !metadata_text(e.value) { return false; }
        for j in i { if edits[j].labels == e.labels && edits[j].key == e.key { return false; } }
    }
    return true;
}
fn metadata_map(m: json::Node?) -> bool {
    guard m else { return true; }
    if !object(m) { return false; }
    var p = m.first;
    while p {
        match p.val { Str => {}, _ => { return false; }, }
        p .= p.next;
    }
    return true;
}
fn valid_metadata(root: json::Node?, name: const u8[:]) -> bool {
    if !node_name(name) || !object(root) || text_of(root, "kind") != "Node" || text_of(root, "apiVersion") != "v1" { return false; }
    let meta = json::member(root, "metadata");
    if !object(meta) || text_of(meta, "name") != name || json::member(meta, "namespace") || json::member(meta, "deletionTimestamp") { return false; }
    if !token(text_of(meta, "uid"), 128) || !token(text_of(meta, "resourceVersion"), 255) { return false; }
    return metadata_map(json::member(meta, "labels")) && metadata_map(json::member(meta, "annotations"));
}

// Guard both object identity and revision before creating any missing map.
fn metadata_patch(name: const u8[:], snapshot: const u8[:], edits: const MetadataEdit[:], patch: u8[>..]&, uid: u8[>..]&) -> i64 {
    if edits.len == 0 || !valid_edits(edits) { return -1; }
    if snapshot.len > 1048576 || !metadata_text(snapshot) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(snapshot, nodes, decoded);
    if err.len != 0 || !valid_metadata(root, name) { return -4; }
    let meta = json::member(root, "metadata");
    let id = text_of(meta, "uid");
    let revision = text_of(meta, "resourceVersion");
    var doc = str("[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"", id, "\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"", revision, "\"}");
    var has_labels = present(json::member(meta, "labels"));
    var has_annotations = present(json::member(meta, "annotations"));
    for e in edits {
        let field = if e.labels { "labels" } else { "annotations" };
        let current = json::member(json::member(meta, field), e.key);
        if e.remove && !present(current) { continue; }
        if (e.labels && !has_labels) || (!e.labels && !has_annotations) {
            doc.append(str(",{\"op\":\"add\",\"path\":\"/metadata/", field, "\",\"value\":{}}"));
            if e.labels { has_labels = true; } else { has_annotations = true; }
        }
        doc.append(str(",{\"op\":\"", if e.remove { "remove" } else { "add" }, "\",\"path\":\"/metadata/", field, "/"));
        for c in e.key { if c == '/' { doc.append("~1"); } else { doc.push(c); } }
        doc.push(34);
        if !e.remove { doc.append(",\"value\":"); json::format_string(doc, e.value); }
        doc.push(125);
        if doc.len >= 16384 { return -2; }
    }
    doc.push(93);
    var saved_id = str(id); uid = copy(saved_id); patch = copy(doc);
    return 0;
}
fn accept_metadata(name: const u8[:], uid: const u8[:], edits: const MetadataEdit[:], status: i64, body: const u8[:], out: u8[>..]&) -> i64 {
    if status != 200 { return if status >= 300 || status < 0 { status } else { -4 }; }
    if !valid_edits(edits) || (edits.len > 0 && uid.len == 0) { return -1; }
    if body.len > 1048576 || !metadata_text(body) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !valid_metadata(root, name) { return -4; }
    let meta = json::member(root, "metadata");
    if uid.len > 0 && text_of(meta, "uid") != uid { return -4; }
    for e in edits {
        let field = if e.labels { "labels" } else { "annotations" };
        let current = json::member(json::member(meta, field), e.key);
        if e.remove {
            if present(current) { return -4; }
        } else {
            let value, found = json::as_string(current);
            if !found || value != e.value { return -4; }
        }
    }
    out = str(body);
    return 0;
}

// Empty edits read the current Node. PATCH consumes and replaces the last confirmed body.
fn node_metadata(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, name: const u8[:], edits: const MetadataEdit[:], snapshot: u8[>..]&) -> i64 {
    if fd <= 0 { return -1; }
    if !node_name(name) || !node_name(server) || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { net::close(fd); return -7; }
    var doc = str(""); var uid = str("");
    if edits.len > 0 {
        let rc = metadata_patch(name, snapshot, edits, doc, uid);
        if rc != 0 { net::close(fd); return rc; }
    }
    let method = if edits.len == 0 { "GET" } else { "PATCH" };
    var body = str("");
    let status = kube_http_client::exchange(fd, server, method, str("/api/v1/nodes/", name), "application/json-patch+json", doc, 1048576, ms, body, true, trust, identity.leaf, identity.key, utc);
    return accept_metadata(name, uid, edits, status, body, snapshot);
}

fn config_phase(phase: const u8[:]) -> bool {
    return phase == "start" || phase == "prepare" || phase == "rotate" || phase == "rotate_keys" || phase == "reencrypt_request" || phase == "reencrypt_active" || phase == "reencrypt_finished";
}
fn valid_stage(record: const u8[:]) -> bool {
    let dash = record.len - 65;
    if dash < 1 || dash > 18 || record[dash] != '-' || !config_phase(record[..dash]) { return false; }
    for c in record[dash + 1..] { if !ascii::is_digit(c) && (c < 'a' || c > 'f') { return false; } }
    return true;
}
// The hash covers the original file bytes, including any final newline.
fn config_record(phase: const u8[:], data: const u8[:], out: u8[>..]&) -> i64 {
    if !config_phase(phase) || data.len == 0 || data.len > 1048576 { return -1; }
    let digest = kube_digest_sha2::sha256_hex(data);
    out = str(phase, "-", digest);
    return 0;
}
fn stage_bytes(path: const u8[:], limit: i64, out: u8[>..]&) -> bool {
    if stat_kind(path, false) != 1 { return false; }
    let size = stat_size(path, false);
    if size <= 0 || size > limit { return false; }
    var bytes = str("");
    var complete = false;
    let opened = with_read_file(path) {
        while bytes.len <= size {
            let n = it(bytes, size + 1 - bytes.len);
            if n <= 0 { complete = n == 0 && bytes.len == size; break; }
        }
    };
    if !opened || !complete { return false; }
    out = copy(bytes);
    return true;
}
fn stage_from_disk(root: const u8[:], phase: const u8[:], out: u8[>..]&) -> i64 {
    if !kube_storage_checkpoint::trusted_directory(root) || !config_phase(phase) { return -1; }
    var data = str("");
    if !stage_bytes(str(root, "/encryption-config.json"), 1048576, data) { return -8; }
    return config_record(phase, data, out);
}
fn restore_stage(root: const u8[:], out: u8[>..]&) -> i64 {
    if !kube_storage_checkpoint::trusted_directory(root) { return -8; }
    let path = str(root, "/encryption-state.json");
    var data = str("");
    if stat_mode(path, false) != 384 || !stage_bytes(path, 83, data) || !valid_stage(data) { return -8; }
    var expected = str("");
    if stage_from_disk(root, data[..data.len - 65], expected) != 0 || expected[..] != data[..] { return -9; }
    out = copy(data);
    return 0;
}
// Single writer, private parent directory. Stage privately before the atomic rename.
fn save_stage(root: const u8[:], record: const u8[:]) -> i64 {
    if !kube_storage_checkpoint::trusted_directory(root) || !valid_stage(record) { return -8; }
    let dest = str(root, "/encryption-state.json");
    let kind = stat_kind(dest, false);
    if kind != 0 && kind != 1 { return -8; }
    let dir = str(root, "/.stage-", getpid(), "-", random_seed());
    if !make_dir(dir) { return -8; }
    defer delete_dir(dir);
    if !chmod(dir, 448) { return -8; }
    let file = str(dir, "/next");
    defer delete_file(file);
    if !write_file_atomic(file, record) || !chmod(file, 384) || stat_mode(file, false) != 384 { return -8; }
    var expected = str("");
    if stage_from_disk(root, record[..record.len - 65], expected) != 0 || expected[..] != record { return -9; }
    if !rename_file(file, dest) { return -8; }
    return 0;
}

// An empty phase bootstraps from the last saved record. On local save failure
// the snapshot still contains the acknowledged remote update.
fn publish_stage(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, name: const u8[:], root: const u8[:], phase: const u8[:], skip_file: bool, snapshot: u8[>..]&) -> i64 {
    if fd <= 0 { return -1; }
    var record = str("");
    let rc = if phase.len == 0 { restore_stage(root, record) } else { stage_from_disk(root, phase, record) };
    if rc != 0 { net::close(fd); return rc; }
    let edits = [MetadataEdit { false, "k3s.io/encryption-config-hash", record[..], false }];
    let status = node_metadata(fd, server, ms, trust, utc, identity, name, edits, snapshot);
    if status != 0 || skip_file || phase.len == 0 { return status; }
    let saved = save_stage(root, record);
    if saved == -9 { return -19; }
    return if saved == 0 { 0 } else { -18 };
}

// Validate an unpaginated selector response. An unannotated peer may be
// joining, but the local control-plane node must attest the expected record.
fn stage_agreement(body: const u8[:], local: const u8[:], record: const u8[:]) -> i64 {
    if !node_name(local) || !valid_stage(record) { return -1; }
    if body.len > 1048576 || !metadata_text(body) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !object(root) || text_of(root, "kind") != "NodeList" || text_of(root, "apiVersion") != "v1" { return -4; }
    let meta = json::member(root, "metadata");
    if !object(meta) || !token(text_of(meta, "resourceVersion"), 255) { return -4; }
    if json::member(meta, "continue") {
        let cursor, ok = json::as_string(json::member(meta, "continue"));
        if !ok || cursor.len != 0 { return -4; }
    }
    let items = json::member(root, "items"); guard items else { return -4; }
    match items.val { Arr => {}, _ => { return -4; }, }
    var found = false;
    var item = items.first;
    var names: u8[..253][>..] = [];
    while item {
        let info = json::member(item, "metadata");
        let name = text_of(info, "name");
        if !object(item) || !object(info) || !node_name(name) || json::member(info, "deletionTimestamp") || names.len >= 256 { return -4; }
        for old in names { if old[..] == name { return -4; } }
        var saved: u8[..253] = []; saved.append(name); names.push(saved);
        let labels = json::member(info, "labels");
        let annotations = json::member(info, "annotations");
        if !metadata_map(labels) || !metadata_map(annotations) || text_of(labels, "node-role.kubernetes.io/control-plane") != "true" { return -4; }
        let marker = json::member(annotations, "k3s.io/encryption-config-hash");
        if marker {
            let value, ok = json::as_string(marker);
            if !ok || !valid_stage(value) { return -4; }
            if value != record { return -9; }
            if name == local { found = true; }
        }
        item .= item.next;
    }
    return if found { 0 } else { -10 };
}

fn check_stages(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, local: const u8[:], root: const u8[:], phase: const u8[:]) -> i64 {
    if fd <= 0 { return -1; }
    if !node_name(local) || !node_name(server) || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { net::close(fd); return -7; }
    var expected = str("");
    let rc = stage_from_disk(root, phase, expected);
    if rc != 0 { net::close(fd); return rc; }
    var body = str("");
    let path = "/api/v1/nodes?labelSelector=node-role.kubernetes.io%2Fcontrol-plane%3Dtrue";
    let status = kube_http_client::exchange(fd, server, "GET", path, "", "", 1048576, ms, body, true, trust, identity.leaf, identity.key, utc);
    if status != 200 { return if status >= 300 || status < 0 { status } else { -4 }; }
    return stage_agreement(body, local, expected);
}

// K3s InstancesV2 returns an ordered list. Keep this source view separate
// from the addresses selected for the status subresource.
struct InstanceAddress { kind: u8[..32], address: u8[..255] }
struct Instance {
    provider:  u8[..1024]            = "", machine_type: u8[..63] = "", region: u8[..63] = "", zone: u8[..63] = "",
    addresses: InstanceAddress[..64] = [],
}
fn instance_exists() -> bool { return true; }
fn instance_shutdown() -> bool { return false; }
fn instance_add(info: Instance&, kind: const u8[:], address: const u8[:]) -> bool {
    if kind.len == 0 || kind.len > 32 || address.len > 255 || info.addresses.len >= 64 { return false; }
    info.addresses.push(InstanceAddress { kind, address });
    return true;
}
fn instance_fields(root: json::Node?, info: Instance&) -> i64 {
    let meta = json::member(root, "metadata");
    let labels = json::member(meta, "labels");
    let annotations = json::member(meta, "annotations");
    let spec = json::member(root, "spec");
    if present(spec) && !object(spec) { return -4; }
    let id, ok = json::as_string(json::member(spec, "providerID"));
    if !ok && present(json::member(spec, "providerID")) { return -4; }
    let machine = text_of(labels, "node.kubernetes.io/instance-type");
    let region = text_of(labels, "topology.kubernetes.io/region");
    let zone = text_of(labels, "topology.kubernetes.io/zone");
    if id.len > 1024 || machine.len > 63 || region.len > 63 || zone.len > 63 { return -2; }
    if id.len == 0 { info.provider = str("k3s://", text_of(meta, "name")); } else { info.provider = id; }
    info.machine_type = if machine.len == 0 { "k3s" } else { machine };
    info.region = region; info.zone = zone;
    let keys = ["k3s.io/internal-ip", "k3s.io/external-ip", "k3s.io/internal-dns", "k3s.io/external-dns", "k3s.io/hostname"];
    let types = ["InternalIP", "ExternalIP", "InternalDNS", "ExternalDNS", "Hostname"];
    for i in keys.len {
        let value = text_of(annotations, keys[i]);
        if value.len != 0 && i < 4 {
            if value.len > 16383 { return -2; }
            for part in split(value, ',') { if !instance_add(info, types[i], part) { return -2; } }
        } else {
            let fallback = if i == 2 || i == 3 { "" } else { text_of(labels, keys[i]) };
            let single = if value.len != 0 { value } else { fallback };
            if single.len == 0 && i == 0 { return -11; }
            if single.len > 0 && !instance_add(info, types[i], single) { return -2; }
        }
    }
    return 0;
}
fn instance_metadata(name: const u8[:], body: const u8[:], result: Instance&) -> i64 {
    if body.len > 1048576 || !metadata_text(body) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !valid_metadata(root, name) { return -4; }
    var staged = Instance { .. };
    let rc = instance_fields(root, staged);
    if rc == 0 { result = staged; }
    return rc;
}

// Parse a decimal IPv4 suffix, including legacy leading zeros, before
// canonicalizing IPv4-mapped IPv6 addresses for comparisons.
fn provider_ip(s: const u8[:], out: u8[:]) -> i64 {
    if s.len == 0 || s.len > 255 || out.len < 16 { return 0; }
    for i in 16 { out[i] = 0; }
    var text = str(s);
    if contains(s, '.') {
        let at = rfind(s, ":") + 1;
        let parts = split(s[at..], '.');
        if parts.len != 4 { return 0; }
        var bytes: u8[4] = [0; 4];
        for i in 4 {
            if parts[i].len == 0 { return 0; }
            var octet = 0;
            for ch in parts[i] {
                if !ascii::is_digit(ch) { return 0; }
                octet = octet * 10 + ch - 48;
                if octet > 255 { return 0; }
            }
            bytes[i] = octet as u8;
        }
        if at == 0 { for i in 4 { out[i] = bytes[i]; } return 4; }
        text = str(s[..at]);
        let hex = "0123456789abcdef";
        for i in 4 {
            if i == 2 { text.push(58); }
            text.push(hex[bytes[i] / 16]); text.push(hex[bytes[i] % 16]);
        }
    }
    if kube_net_ip::parse(text, out) != 16 { return 0; }
    for i in 10 { if out[i] != 0 { return 16; } }
    if out[10] != 255 || out[11] != 255 { return 16; }
    for i in 4 { out[i] = out[i + 12]; }
    for i in 4..16 { out[i] = 0; }
    return 4;
}

fn select_addresses(provided: const u8[:], source: const Instance&, result: Instance&) -> i64 {
    if provided.len > 511 { return -12; }
    let required = split(provided, ',');
    if required.len < 1 || required.len > 2 { return -12; }
    var staged = source; staged.addresses.clear();
    var family = 0;
    let zero: u8[16] = [0; 16];
    for ip in required {
        var target: u8[16] = [0; 16];
        let size = provider_ip(ip, target);
        if size == 0 || size == family || (required.len == 2 && target[..] == zero[..]) { return -12; }
        family = size;
        let old = staged.addresses.len;
        for item in source.addresses {
            var candidate: u8[16] = [0; 16];
            if provider_ip(item.address, candidate) == size && candidate[..] == target[..] {
                staged.addresses.push(item);
            }
        }
        if staged.addresses.len == old { return -12; }
    }
    let selected = staged.addresses.len;
    for item in source.addresses {
        var replaced = false;
        for i in selected { if staged.addresses[i].kind[..] == item.kind[..] { replaced = true; } }
        if !replaced { staged.addresses.push(item); }
    }
    result = staged; return 0;
}

fn address_list(root: json::Node?, result: Instance&) -> bool {
    let status = json::member(root, "status");
    if present(status) && !object(status) { return false; }
    let entries = json::member(status, "addresses");
    guard entries else { return true; }
    match entries.val { Arr => {}, _ => { return false; }, }
    var entry = entries.first;
    while entry {
        let value, ok = json::as_string(json::member(entry, "address"));
        if !object(entry) || !ok || !instance_add(result, text_of(entry, "type"), value) { return false; }
        entry .= entry.next;
    }
    return true;
}
fn same_addresses(left: const Instance&, right: const Instance&) -> bool {
    if left.addresses.len != right.addresses.len { return false; }
    for i in left.addresses.len {
        if left.addresses[i].kind[..] != right.addresses[i].kind[..] || left.addresses[i].address[..] != right.addresses[i].address[..] { return false; }
    }
    return true;
}
fn instance_plan(name: const u8[:], snapshot: const u8[:], patch: u8[>..]&, expected: Instance&) -> i64 {
    if snapshot.len > 1048576 || !metadata_text(snapshot) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(snapshot, nodes, decoded);
    if err.len != 0 || !valid_metadata(root, name) { return -4; }
    let meta = json::member(root, "metadata");
    var info = Instance { .. };
    let rc = instance_fields(root, info);
    if rc != 0 { return rc; }
    let taints = json::member(json::member(root, "spec"), "taints");
    if taints {
        match taints.val { Arr => {}, _ => { return -4; }, }
        var t = taints.first;
        while t {
            if !object(t) { return -4; }
            if text_of(t, "key") == "node.cloudprovider.kubernetes.io/uninitialized" { return -13; }
            t .= t.next;
        }
    }
    var old = Instance { .. };
    if !address_list(root, old) { return -4; }
    var hostname = false;
    for addr in info.addresses { if addr.kind[..] == "Hostname" { hostname = true; } }
    if !hostname {
        for addr in old.addresses {
            if addr.kind[..] == "Hostname" && !instance_add(info, addr.kind, addr.address) { return -2; }
        }
    }
    var desired = info;
    let provided = json::member(json::member(meta, "annotations"), "alpha.kubernetes.io/provided-node-ip");
    if provided {
        let value, ok = json::as_string(provided);
        if !ok || select_addresses(value, info, desired) != 0 { return -12; }
    }
    if same_addresses(old, desired) { patch.clear(); expected = desired; return 0; }
    // Merge patch replaces the complete address array, including dual-stack IPs.
    let id = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    var data = str("{\"metadata\":{\"uid\":\"", id, "\",\"resourceVersion\":\"", rv, "\"},\"status\":{\"addresses\":[");
    for i in desired.addresses.len {
        if i > 0 { data.push(44); }
        data.append("{\"type\":"); json::format_string(data, desired.addresses[i].kind);
        data.append(",\"address\":"); json::format_string(data, desired.addresses[i].address);
        data.push(125);
    }
    data.append("]}}");
    if data.len > 16384 { return -2; }
    patch = copy(data); expected = desired; return 0;
}

fn reconcile_addresses(fd: i64, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, name: const u8[:], snapshot: u8[>..]&, changed: bool&) -> i64 {
    if fd <= 0 { return -1; }
    if !node_name(server) || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { net::close(fd); return -7; }
    var patch = str(""); var expected = Instance { .. };
    let rc = instance_plan(name, snapshot, patch, expected);
    if rc != 0 { net::close(fd); return rc; }
    if patch.len == 0 { net::close(fd); changed = false; return 0; }
    var body = str("");
    let status = kube_http_client::exchange(fd, server, "PATCH", str("/api/v1/nodes/", name, "/status"), "application/merge-patch+json", patch, 1048576, ms, body, true, trust, identity.leaf, identity.key, utc);
    return accept_addresses(name, patch, status, body, snapshot, changed);
}

fn accept_addresses(name: const u8[:], patch: const u8[:], status: i64, body: const u8[:], snapshot: u8[>..]&, changed: bool&) -> i64 {
    if status != 200 { return if status < 0 || status >= 300 { status } else { -4 }; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    if body.len > 1048576 || patch.len > 16384 || !metadata_text(patch) { return -4; }
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !metadata_text(body) || !valid_metadata(root, name) { return -4; }
    var request: json::Node[>..] = []; var scratch = str("");
    let sent, error = json::parse(patch, request, scratch);
    let meta = json::member(sent, "metadata");
    if error.len != 0 || !object(sent) || !object(meta) || !token(text_of(meta, "resourceVersion"), 255) { return -4; }
    if text_of(json::member(root, "metadata"), "uid") != text_of(meta, "uid") { return -4; }
    var expected = Instance { .. };
    if !address_list(sent, expected) || expected.addresses.len == 0 { return -4; }
    var actual = Instance { .. };
    if !address_list(root, actual) || !same_addresses(expected, actual) { return -4; }
    snapshot = str(body); changed = true; return 0;
}

// For a new Node use the provider's stable fields. After initialization
// the upstream node controller uses the beta labels as primary values.
struct CloudPlan {
    uid:    u8[..128] = "", revision: u8[..255] = "", provider: u8[..1024] = "",
    set:    bool[6]   = [false; 6], values: u8[..63][6] = [""; 6],
    remove: i64[..64] = [], preserved: u8[..64] = "",
}
fn cloud_key(index: i64) -> const u8[:] {
    let keys = ["beta.kubernetes.io/instance-type", "failure-domain.beta.kubernetes.io/region", "failure-domain.beta.kubernetes.io/zone", "node.kubernetes.io/instance-type", "topology.kubernetes.io/region", "topology.kubernetes.io/zone"];
    return if index < 0 || index >= 6 { "" } else { keys[index] };
}
fn cloud_taints(spec: json::Node?, plan: CloudPlan&) -> bool {
    let items = json::member(spec, "taints");
    guard items else { return true; }
    match items.val { Arr => {}, _ => { return false; }, }
    var row = items.first; var i = 0; var retained = str("");
    while row {
        if i >= 64 || !object(row) { return false; }
        let key = text_of(row, "key"); let effect = text_of(row, "effect");
        if !metadata_key(key) || (effect != "NoSchedule" && effect != "PreferNoSchedule" && effect != "NoExecute") { return false; }
        if key == "node.cloudprovider.kubernetes.io/uninitialized" { plan.remove.push(i); }
        else {
            for field in ["key", "effect", "value", "timeAdded"] {
                let node = json::member(row, field);
                let text, ok = json::as_string(node);
                if !ok && present(node) { return false; }
                json::format_string(retained, text);
            }
        }
        i += 1; row .= row.next;
    }
    if retained.len > 0 { plan.preserved = kube_digest_sha2::sha256_hex(retained); }
    return true;
}
fn cloud_plan(name: const u8[:], body: const u8[:], out: u8[>..]&, result: CloudPlan&) -> i64 {
    return bound_cloud_plan(name, body, "", out, result);
}
fn bound_cloud_plan(name: const u8[:], body: const u8[:], owner: const u8[:], out: u8[>..]&, result: CloudPlan&) -> i64 {
    if body.len > 1048576 || !metadata_text(body) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !valid_metadata(root, name) { return -4; }
    let meta = json::member(root, "metadata");
    if owner.len > 0 && text_of(meta, "uid") != owner { return -14; }
    let labels = json::member(meta, "labels");
    let spec = json::member(root, "spec");
    var plan = CloudPlan { .. };
    if (present(spec) && !object(spec)) || !cloud_taints(spec, plan) { return -4; }
    let provider, valid = json::as_string(json::member(spec, "providerID"));
    if (!valid && present(json::member(spec, "providerID"))) || provider.len > 1024 { return -4; }
    plan.uid = text_of(meta, "uid"); plan.revision = text_of(meta, "resourceVersion");
    plan.provider = provider;
    if plan.remove.len > 0 {
        var info = Instance { .. };
        let code = instance_fields(root, info);
        if code != 0 { return code; }
        let ip = json::member(json::member(meta, "annotations"), "alpha.kubernetes.io/provided-node-ip");
        if ip {
            let value, ok = json::as_string(ip);
            var selected = Instance { .. };
            if !ok || select_addresses(value, info, selected) != 0 { return -12; }
        }
        plan.provider = info.provider;
        let fields = [info.machine_type[..], info.region[..], info.zone[..]];
        for i in 3 {
            if fields[i].len != 0 {
                if !metadata_component(fields[i]) { return -4; }
                plan.set[i] = true; plan.set[i + 3] = true;
                plan.values[i] = fields[i]; plan.values[i + 3] = fields[i];
            }
        }
    } else {
        for i in 3 {
            let primary, found = json::as_string(json::member(labels, cloud_key(i)));
            if found {
                if primary.len > 0 && !metadata_component(primary) { return -4; }
                plan.set[i + 3] = true; plan.values[i + 3] = primary;
            }
        }
    }
    var ops = str("");
    if provider.len == 0 && plan.provider.len > 0 {
        ops.append(",{\"op\":\"add\",\"path\":\"/spec/providerID\",\"value\":");
        json::format_string(ops, plan.provider); ops.push(125);
    }
    var created = present(labels);
    for i in 6 {
        if !plan.set[i] { continue; }
        let key = cloud_key(i);
        let current, exists = json::as_string(json::member(labels, key));
        if exists && current == plan.values[i][..] { continue; }
        if !created { ops.append(",{\"op\":\"add\",\"path\":\"/metadata/labels\",\"value\":{}}"); created = true; }
        ops.append(",{\"op\":\"add\",\"path\":\"/metadata/labels/");
        for c in key { if c == '/' { ops.append("~1"); } else { ops.push(c); } }
        ops.append("\",\"value\":"); json::format_string(ops, plan.values[i]); ops.push(125);
    }
    // Removing higher indices first keeps all remaining indices valid.
    var n = plan.remove.len;
    while n > 0 {
        n -= 1;
        ops.append(str(",{\"op\":\"remove\",\"path\":\"/spec/taints/", plan.remove[n], "\"}"));
    }
    if ops.len == 0 { out.clear(); }
    else {
        let data = str("[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"", plan.uid, "\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"", plan.revision, "\"}", ops, "]");
        if data.len > 16384 { return -2; }
        out = copy(data);
    }
    result = plan; return 0;
}
fn cloud_ack(name: const u8[:], plan: const CloudPlan&, status: i64, body: const u8[:], snapshot: u8[>..]&) -> i64 {
    if status != 200 { return if status >= 300 || status < 0 { status } else { -4 }; }
    if body.len > 1048576 || !metadata_text(body) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !valid_metadata(root, name) { return -4; }
    let meta = json::member(root, "metadata"); let spec = json::member(root, "spec");
    if present(spec) && !object(spec) { return -4; }
    let provider, ok = json::as_string(json::member(spec, "providerID"));
    if !ok && present(json::member(spec, "providerID")) { return -4; }
    if text_of(meta, "uid") != plan.uid[..] || provider != plan.provider[..] { return -4; }
    var after = CloudPlan { .. };
    if !cloud_taints(spec, after) || after.remove.len != 0 || after.preserved[..] != plan.preserved[..] { return -4; }
    let labels = json::member(meta, "labels");
    for i in 6 {
        if !plan.set[i] { continue; }
        let v, ok = json::as_string(json::member(labels, cloud_key(i)));
        if !ok || v != plan.values[i][..] { return -4; }
    }
    snapshot = str(body); return 0;
}

struct CloudSync {
    attempts: i64 = 0, conflicts: i64 = 0, spec_written: bool = false, status_written: bool = false,
}
// Replan against fresh state after conflicts. Never carry an old plan
// across a resourceVersion change or continue against a different UID.
fn sync_cloud(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, name: const u8[:], snapshot: u8[>..]&, report: CloudSync&) -> i64 {
    if !node_name(server) || !node_name(name) || port < 1 || port > 65535 || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { return -7; }
    let read: MetadataEdit[0] = [];
    report = CloudSync { .. };
    var current = str(snapshot);
    var uid = str(""); var previous = str("");
    var conflict = 0; var need_addresses = false;
    for attempt in 20 {
        report.attempts = attempt + 1;
        if current.len == 0 || attempt > 0 {
            if attempt > 0 { sleep_ms(50 + (random_seed() % 50) as i64); }
            let fetched = node_metadata(net::connect_tcp(host, port, ms), server, ms, trust, utc, identity, name, read, current);
            if fetched != 0 { return fetched; }
        }
        var patch = str(""); var plan = CloudPlan { .. };
        let rc = bound_cloud_plan(name, current, uid, patch, plan);
        if rc != 0 { return rc; }
        if attempt == 0 { uid = str(plan.uid); }
        else {
            if plan.revision[..] == previous[..] { return conflict; }
        }
        previous = str(plan.revision);
        if patch.len != 0 {
            let fd = net::connect_tcp(host, port, ms);
            if fd <= 0 { return -1; }
            var reply = str("");
            let status = kube_http_client::exchange(fd, server, "PATCH", str("/api/v1/nodes/", name), "application/json-patch+json", patch, 1048576, ms, reply, true, trust, identity.leaf, identity.key, utc);
            let code = cloud_ack(name, plan, status, reply, current);
            if code == 409 || code == 422 { report.conflicts += 1; conflict = code; continue; }
            if code != 0 { return code; }
            report.spec_written = true;
            snapshot = copy(current);
            if plan.remove.len > 0 { need_addresses = true; }
        }
        if need_addresses {
            var changed = false;
            let result = reconcile_addresses(net::connect_tcp(host, port, ms), server, ms, trust, utc, identity, name, current, changed);
            if result == 409 || result == 422 {
                var done = CloudPlan { .. }; var unused = str("");
                if cloud_plan(name, current, unused, done) != 0 { return -4; }
                previous = str(done.revision); report.conflicts += 1; conflict = result; continue;
            }
            if result != 0 { return result; }
            report.status_written = changed;
        }
        snapshot = copy(current); return 0;
    }
    return conflict;
}

// ServiceLB status uses the nodes hosting ready load-balancer pods.
struct ServiceView {
    uid:      u8[..128] = "", revision: u8[..255] = "", local: bool = false,
    families: i64[..2]  = [], ingress: u8[..64][..128] = [],
}
struct LBNodes { names: u8[..253][..256] = [] }
fn lb_label(name: const u8[:]) -> bool {
    return name.len <= 63 && !contains(name, '.') && node_name(name);
}
fn lb_name(name: const u8[:], uid: const u8[:]) -> u8[>..] {
    if !lb_label(name) || uid.len < 8 { return str(""); }
    for c in uid[..8] { if ascii::hex_value(c) < 0 || (c >= 65 && c <= 90) { return str(""); } }
    var n = min(48, name.len);
    while n > 0 && name[n - 1] == '-' { n -= 1; }
    return str("svclb-", name[..n], "-", uid[..8]);
}
fn lb_contains(set: const LBNodes&, name: const u8[:]) -> bool {
    for n in set.names { if n[..] == name { return true; } }
    return false;
}
fn lb_include(set: LBNodes&, name: const u8[:]) -> bool {
    if !node_name(name) { return false; }
    if lb_contains(set, name) { return true; }
    if set.names.len >= 256 { return false; }
    var value: u8[..253] = []; value.append(name); set.names.push(value);
    return true;
}
fn lb_service(ns: const u8[:], name: const u8[:], data: const u8[:], out: ServiceView&) -> i64 {
    if !lb_label(ns) || !lb_label(name) || data.len > 1048576 || !metadata_text(data) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len != 0 || !object(root) || text_of(root, "kind") != "Service" || text_of(root, "apiVersion") != "v1" { return -4; }
    let meta = json::member(root, "metadata"); let spec = json::member(root, "spec");
    if !object(meta) || !object(spec) || text_of(meta, "name") != name || text_of(meta, "namespace") != ns { return -4; }
    if !token(text_of(meta, "uid"), 128) || !token(text_of(meta, "resourceVersion"), 255) { return -4; }
    if present(json::member(meta, "deletionTimestamp")) || text_of(spec, "type") != "LoadBalancer" || present(json::member(spec, "loadBalancerClass")) { return -15; }
    var view = ServiceView { .. };
    view.uid = text_of(meta, "uid"); view.revision = text_of(meta, "resourceVersion");
    let policy = text_of(spec, "externalTrafficPolicy");
    if policy != "" && policy != "Local" && policy != "Cluster" { return -4; }
    view.local = policy == "Local";
    let families = json::member(spec, "ipFamilies"); guard families else { return -4; }
    match families.val { Arr => {}, _ => { return -4; }, }
    var family = families.first;
    while family {
        let text, ok = json::as_string(family);
        let size = if text == "IPv4" { 4 } else if text == "IPv6" { 16 } else { 0 };
        if !ok || size == 0 || view.families.len >= 2 || contains(view.families, size) { return -4; }
        view.families.push(size); family .= family.next;
    }
    if view.families.len == 0 { return -4; }
    let status = json::member(root, "status"); let lb = json::member(status, "loadBalancer");
    if (present(status) && !object(status)) || (present(lb) && !object(lb)) { return -4; }
    let ingress = json::member(lb, "ingress");
    if ingress {
        match ingress.val { Arr => {}, _ => { return -4; }, }
        var row = ingress.first;
        while row {
            let address = text_of(row, "ip");
            if !object(row) || address.len > 64 || view.ingress.len >= 128 { return -4; }
            var item: u8[..64] = []; item.append(address); view.ingress.push(item);
            row .= row.next;
        }
    }
    out = view; return 0;
}
fn lb_list(root: json::Node?, kind: const u8[:]) -> bool {
    let version = if kind == "DaemonSetList" { "apps/v1" } else if kind == "EndpointSliceList" { "discovery.k8s.io/v1" } else { "v1" };
    if !object(root) || text_of(root, "kind") != kind || text_of(root, "apiVersion") != version { return false; }
    let meta = json::member(root, "metadata");
    if !object(meta) || !token(text_of(meta, "resourceVersion"), 255) { return false; }
    if json::member(meta, "continue") {
        let cursor, ok = json::as_string(json::member(meta, "continue"));
        if !ok || cursor.len != 0 { return false; }
    }
    let items = json::member(root, "items"); guard items else { return false; }
    match items.val { Arr => { return true; }, _ => { return false; }, }
}
fn lb_endpoints(ns: const u8[:], name: const u8[:], data: const u8[:], set: LBNodes&) -> bool {
    if data.len > 1048576 || !metadata_text(data) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len != 0 || !lb_list(root, "EndpointSliceList") { return false; }
    let items = json::member(root, "items"); guard items else { return false; }
    var item = items.first;
    while item {
        let meta = json::member(item, "metadata"); let labels = json::member(meta, "labels");
        if !object(item) || !object(meta) || !metadata_map(labels) { return false; }
        if text_of(meta, "namespace") == ns && text_of(labels, "kubernetes.io/service-name") == name {
            let entries = json::member(item, "endpoints"); guard entries else { return false; }
            // Empty repeated fields may round-trip through protobuf as JSON null.
            match entries.val { Arr => {}, Null => {}, _ => { return false; }, }
            var ep = entries.first;
            while ep {
                let cond = json::member(ep, "conditions"); let target = json::member(ep, "targetRef");
                if !object(ep) || (present(cond) && !object(cond)) || (present(target) && !object(target)) { return false; }
                let ready, ok = json::as_bool(json::member(cond, "ready"));
                let host = text_of(ep, "nodeName");
                if ok && ready && text_of(target, "kind") == "Pod" && host.len > 0 && !lb_include(set, host) { return false; }
                ep .= ep.next;
            }
        }
        item .= item.next;
    }
    return true;
}
fn lb_pods(ns: const u8[:], name: const u8[:], lb_ns: const u8[:], data: const u8[:], local: bool, ready: const LBNodes&, hosts: LBNodes&) -> bool {
    if data.len > 1048576 || !metadata_text(data) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len != 0 || !lb_list(root, "PodList") { return false; }
    let items = json::member(root, "items"); guard items else { return false; }
    var item = items.first;
    while item {
        let meta = json::member(item, "metadata"); let labels = json::member(meta, "labels");
        if !object(item) || !object(meta) || !metadata_map(labels) { return false; }
        if text_of(meta, "namespace") == lb_ns && text_of(labels, "svccontroller.k3s.cattle.io/svcname") == name && text_of(labels, "svccontroller.k3s.cattle.io/svcnamespace") == ns {
            let spec = json::member(item, "spec"); let status = json::member(item, "status");
            if !object(spec) || (present(status) && !object(status)) { return false; }
            let host = text_of(spec, "nodeName");
            let conditions = json::member(status, "conditions");
            if conditions {
                match conditions.val { Arr => {}, _ => { return false; }, }
                var condition = conditions.first; var seen = false;
                while condition {
                    if !object(condition) { return false; }
                    if text_of(condition, "type") == "Ready" {
                        if seen { return false; } seen = true;
                        if host.len > 0 && text_of(status, "podIP").len > 0 && text_of(condition, "status") == "True" && (!local || lb_contains(ready, host)) && !lb_include(hosts, host) { return false; }
                    }
                    condition .= condition.next;
                }
            }
        }
        item .= item.next;
    }
    return true;
}

fn lb_less(a: const u8[:], b: const u8[:]) -> bool {
    for i in min(a.len, b.len) { if a[i] != b[i] { return a[i] < b[i]; } }
    return a.len < b.len;
}
fn lb_insert(view: ServiceView&, ip: const u8[:]) -> bool {
    if ip.len > 64 { return false; }
    for existing in view.ingress { if existing[..] == ip { return true; } }
    if view.ingress.len >= 128 { return false; }
    var value: u8[..64] = []; value.append(ip);
    view.ingress.push(value);
    var i = view.ingress.len - 1;
    while i > 0 && lb_less(value, view.ingress[i - 1]) {
        view.ingress[i] = view.ingress[i - 1]; i -= 1;
    }
    view.ingress[i] = value; return true;
}
fn lb_addresses(data: const u8[:], hosts: const LBNodes&, rootless: bool, desired: ServiceView&) -> bool {
    if desired.families.len != 1 && desired.families.len != 2 { return false; }
    if desired.families.len == 2 && desired.families[0] == desired.families[1] { return false; }
    for family in desired.families { if family != 4 && family != 16 { return false; } }
    if data.len > 1048576 || !metadata_text(data) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len != 0 || !lb_list(root, "NodeList") { return false; }
    let items = json::member(root, "items"); guard items else { return false; }
    var item = items.first;
    var internal = ServiceView { .. }; var external = ServiceView { .. }; var seen = LBNodes { .. };
    while item {
        let meta = json::member(item, "metadata"); let name = text_of(meta, "name");
        if !object(item) || !object(meta) || !node_name(name) { return false; }
        if lb_contains(hosts, name) {
            if lb_contains(seen, name) || !lb_include(seen, name) { return false; }
            var info = Instance { .. };
            if !address_list(item, info) { return false; }
            for row in info.addresses {
                if row.kind[..] == "ExternalIP" && !lb_insert(external, row.address) { return false; }
                if row.kind[..] == "InternalIP" && !lb_insert(internal, row.address) { return false; }
            }
        }
        item .= item.next;
    }
    // Global external preference precedes family filtering.
    let pool = if external.ingress.len > 0 { external } else { internal };
    desired.ingress.clear();
    for family in desired.families {
        for ip in pool.ingress {
            var bytes: u8[16] = [0; 16];
            if provider_ip(ip, bytes) == family {
                if rootless { return lb_insert(desired, "127.0.0.1"); }
                desired.ingress.push(ip);
            }
        }
    }
    return true;
}
fn lb_same(left: const ServiceView&, right: const ServiceView&) -> bool {
    if left.ingress.len != right.ingress.len { return false; }
    for i in left.ingress.len { if left.ingress[i][..] != right.ingress[i][..] { return false; } }
    return true;
}
fn lb_plan(ns: const u8[:], name: const u8[:], lb_ns: const u8[:], service: const u8[:], pods: const u8[:], nodes: const u8[:], slices: const u8[:], rootless: bool, patch: u8[>..]&, result: ServiceView&) -> i64 {
    if !lb_label(lb_ns) { return -1; }
    var current = ServiceView { .. };
    let rc = lb_service(ns, name, service, current);
    if rc != 0 { return rc; }
    var ready = LBNodes { .. }; var hosts = LBNodes { .. };
    if current.local && !lb_endpoints(ns, name, slices, ready) { return -4; }
    if !lb_pods(ns, name, lb_ns, pods, current.local, ready, hosts) { return -4; }
    var desired = current;
    if !lb_addresses(nodes, hosts, rootless, desired) { return -4; }
    if lb_same(current, desired) { patch.clear(); result = desired; return 0; }
    var doc = str("{\"metadata\":{\"uid\":\"", current.uid, "\",\"resourceVersion\":\"", current.revision, "\"},\"status\":{\"loadBalancer\":{\"ingress\":[");
    for i in desired.ingress.len {
        if i > 0 { doc.push(44); }
        doc.append(str("{\"ip\":\"", desired.ingress[i], "\"}"));
    }
    doc.append("]}}}");
    if doc.len > 16384 { return -2; }
    patch = copy(doc); result = desired; return 0;
}
fn lb_confirm(ns: const u8[:], name: const u8[:], expected: const ServiceView&, status: i64, body: const u8[:], result: ServiceView&) -> i64 {
    if status != 200 { return if status >= 300 || status < 0 { status } else { -4 }; }
    var actual = ServiceView { .. };
    if lb_service(ns, name, body, actual) != 0 || actual.uid[..] != expected.uid[..] || !lb_same(actual, expected) { return -4; }
    result = actual; return 0;
}
fn lb_rpc(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, path: const u8[:], patch: const u8[:], body: u8[>..]&) -> i64 {
    if !node_name(server) || port < 1 || port > 65535 || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { return -7; }
    let fd = net::connect_tcp(host, port, ms); if fd <= 0 { return -1; }
    let verb = if patch.len == 0 { "GET" } else { "PATCH" };
    return kube_http_client::exchange(fd, server, verb, path, "application/merge-patch+json", patch, 1048576, ms, body, true, trust, identity.leaf, identity.key, utc);
}
fn sync_lb(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, ns: const u8[:], name: const u8[:], lb_ns: const u8[:], rootless: bool, result: ServiceView&, changed: bool&) -> i64 {
    if !lb_label(ns) || !lb_label(name) || !lb_label(lb_ns) { return -1; }
    let path = str("/api/v1/namespaces/", ns, "/services/", name);
    var service = str(""); var pods = str(""); var nodes = str(""); var slices = str("");
    var code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", service);
    if code != 200 { return if code >= 300 || code < 0 { code } else { -4 }; }
    var view = ServiceView { .. };
    let parsed = lb_service(ns, name, service, view); if parsed != 0 { return parsed; }
    if view.local {
        let target = str("/apis/discovery.k8s.io/v1/namespaces/", ns, "/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3D", name);
        code = lb_rpc(host, port, server, ms, trust, utc, identity, target, "", slices);
        if code != 200 { return if code >= 300 || code < 0 { code } else { -4 }; }
    }
    let target = str("/api/v1/namespaces/", lb_ns, "/pods?labelSelector=svccontroller.k3s.cattle.io%2Fsvcname%3D", name, "%2Csvccontroller.k3s.cattle.io%2Fsvcnamespace%3D", ns);
    code = lb_rpc(host, port, server, ms, trust, utc, identity, target, "", pods);
    if code != 200 { return if code >= 300 || code < 0 { code } else { -4 }; }
    code = lb_rpc(host, port, server, ms, trust, utc, identity, "/api/v1/nodes", "", nodes);
    if code != 200 { return if code >= 300 || code < 0 { code } else { -4 }; }
    var patch = str("");
    let rc = lb_plan(ns, name, lb_ns, service, pods, nodes, slices, rootless, patch, view);
    if rc != 0 { return rc; }
    if patch.len == 0 { result = view; changed = false; return 0; }
    var reply = str("");
    code = lb_rpc(host, port, server, ms, trust, utc, identity, str(path, "/status"), patch, reply);
    let confirmed = lb_confirm(ns, name, view, code, reply, result);
    if confirmed == 0 { changed = true; }
    return confirmed;
}

// ServiceLB loadBalancerSourceRanges are CIDRs. Clear host bits before
// deduplication, and compress the first longest IPv6 zero run.
fn ds_range(raw: const u8[:]) -> u8[>..] {
    let ip, mask, ok = split_once(trim(raw), '/');
    if !ok || mask.len == 0 || mask.len > 3 { return str(""); }
    for c in mask { if !ascii::is_digit(c) { return str(""); } }
    let bits, valid = parse_int(mask);
    var addr: u8[16] = [0; 16];
    let size = kube_net_ip::parse(ip, addr);
    if !valid || size == 0 || bits < 0 || bits > size * 8 { return str(""); }
    for i in bits..size * 8 { addr[i / 8] &= (255 - (128 >> (i % 8))) as u8; }
    if size == 4 { return str(addr[0] as i64, ".", addr[1] as i64, ".", addr[2] as i64, ".", addr[3] as i64, "/", bits); }
    var best = -1; var count = 1; var run = 0;
    for i in 8 {
        if addr[2 * i] == 0 && addr[2 * i + 1] == 0 { run += 1; } else { run = 0; }
        if run > count { count = run; best = i + 1 - run; }
    }
    let hex = "0123456789abcdef"; var out = str("");
    var i = 0;
    while i < 8 {
        if i == best { out.append("::"); i += count; continue; }
        if i > 0 && !ends_with(out, ":") { out.push(58); }
        let word = (addr[2 * i] as i64) * 256 + addr[2 * i + 1];
        var shift = 12; while shift > 0 && (word >> shift) == 0 { shift -= 4; }
        while shift >= 0 { out.push(hex[(word >> shift) & 15]); shift -= 4; }
        i += 1;
    }
    out.append(str("/", bits)); return out;
}
fn ds_ranges(spec: json::Node?, ann: json::Node?, ipv6: bool, out: u8[>..]&) -> bool {
    var list = ServiceView { .. };
    let items = json::member(spec, "loadBalancerSourceRanges");
    if items {
        match items.val { Arr => {}, _ => { return false; }, }
        var row = items.first;
        while row {
            let text, ok = json::as_string(row);
            let cidr = ds_range(text);
            if !ok || cidr.len == 0 || !lb_insert(list, cidr) { return false; }
            row .= row.next;
        }
    }
    if list.ingress.len == 0 {
        let raw = trim(text_of(ann, "service.beta.kubernetes.io/load-balancer-source-ranges"));
        if raw.len > 8192 { return false; }
        if raw.len == 0 { out.append("0.0.0.0/0"); }
        else {
            for part in split(raw, ',') {
                let cidr = ds_range(part);
                if cidr.len == 0 || !lb_insert(list, cidr) { return false; }
            }
        }
    }
    for i in list.ingress.len { if i > 0 { out.push(44); } out.append(list.ingress[i]); }
    if ipv6 && out[..] == "0.0.0.0/0" { out.append(",::/0"); }
    return true;
}
fn ds_tolerations(raw: const u8[:], out: u8[>..]&) -> bool {
    if raw.len == 0 || raw.len > 4096 { return false; }
    var p = kube_val::Pool { .. };
    let list, err = kube_lb_yaml::parse(p, raw);
    if err.len != 0 || list < 0 || p.vals[list].kind != kube_val::KIND_ARR || kube_val::arr_len(p, list) > 32 { return false; }
    for i in kube_val::arr_len(p, list) {
        let item = kube_val::arr_get(p, list, i);
        if item < 0 || p.vals[item].kind != kube_val::KIND_OBJ { return false; }
        for field in ["key", "value", "operator", "effect"] {
            let n = kube_val::obj_get(p, item, field);
            if n >= 0 && p.vals[n].kind != kube_val::KIND_STR { return false; }
        }
        let key = kube_val::obj_get_str(p, item, "key"); let value = kube_val::obj_get_str(p, item, "value");
        let effect = kube_val::obj_get_str(p, item, "effect"); let op = kube_val::obj_get_str(p, item, "operator");
        if (key.len == 0 && op != "Exists") || (op == "Exists" && value.len > 0) || (op != "" && op != "Equal" && op != "Exists") { return false; }
        if (key.len > 0 && !metadata_key(key)) || (value.len > 0 && !metadata_component(value)) { return false; }
        if effect != "" && effect != "NoSchedule" && effect != "NoExecute" && effect != "PreferNoSchedule" { return false; }
        out.append(str(",{\"operator\":\"", if op == "" { "Equal" } else { op }, "\""));
        if key.len > 0 { out.append(str(",\"key\":\"", key, "\"")); }
        if value.len > 0 { out.append(str(",\"value\":\"", value, "\"")); }
        if effect.len > 0 { out.append(str(",\"effect\":\"", effect, "\"")); }
        let sec = kube_val::obj_get(p, item, "tolerationSeconds");
        if sec >= 0 {
            if p.vals[sec].kind != kube_val::KIND_INT || effect != "NoExecute" { return false; }
            out.append(str(",\"tolerationSeconds\":", p.vals[sec].ival));
        }
        out.push(125);
    }
    return true;
}
fn ds_selector(nodes: const u8[:], enabled: bool&) -> i64 {
    if nodes.len > 1048576 || !metadata_text(nodes) { return -4; }
    var tree: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(nodes, tree, decoded);
    if err.len != 0 || !lb_list(root, "NodeList") { return -4; }
    let items = json::member(root, "items"); guard items else { return -4; }
    var item = items.first; var found = false;
    while item {
        let meta = json::member(item, "metadata"); let labels = json::member(meta, "labels");
        if !object(item) || !object(meta) || !metadata_map(labels) { return -4; }
        if present(json::member(labels, "svccontroller.k3s.cattle.io/enablelb")) { found = true; }
        item .= item.next;
    }
    enabled = found; return 0;
}

fn ds_containers(spec: json::Node?, view: const ServiceView&, image: const u8[:], ranges: const u8[:], out: u8[>..]&) -> bool {
    let ips = json::member(spec, "clusterIPs"); guard ips else { return false; }
    match ips.val { Arr => {}, _ => { return false; }, }
    var targets = str(""); var ip = ips.first; var index = 0;
    while ip {
        let text, ok = json::as_string(ip); var bytes: u8[16] = [0; 16];
        if !ok || index >= view.families.len || kube_net_ip::parse(text, bytes) != view.families[index] { return false; }
        if index > 0 { targets.push(44); } targets.append(text); index += 1; ip .= ip.next;
    }
    if index != view.families.len { return false; }
    let ports = json::member(spec, "ports"); guard ports else { return false; }
    match ports.val { Arr => {}, _ => { return false; }, }
    var port = ports.first; var names = LBNodes { .. };
    while port {
        if !object(port) || names.names.len >= 32 { return false; }
        let proto = text_of(port, "protocol");
        let lower = if proto == "TCP" { "tcp" } else if proto == "UDP" { "udp" } else if proto == "SCTP" { "sctp" } else { "" };
        let n, ok = json::as_i64(json::member(port, "port"));
        let host, valid = json::as_i64(json::member(port, "nodePort"));
        if lower.len == 0 || !ok || n < 1 || n > 65535 || (view.local && (!valid || host < 1 || host > 65535)) { return false; }
        let label = str("lb-", lower, "-", n);
        if lb_contains(names, label) || !lb_include(names, label) { return false; }
        if names.names.len > 1 { out.push(44); }
        out.append(str("{\"name\":\"", label, "\",\"image\":")); json::format_string(out, image);
        out.append(str(",\"imagePullPolicy\":\"IfNotPresent\",\"ports\":[{\"name\":\"", label, "\",\"containerPort\":", n, ",\"hostPort\":", n, ",\"protocol\":\"", proto, "\"}],\"env\":["));
        out.append(str("{\"name\":\"SRC_PORT\",\"value\":\"", n, "\"},{\"name\":\"SRC_RANGES\",\"value\":\"", ranges, "\"},{\"name\":\"DEST_PROTO\",\"value\":\"", proto, "\"},"));
        out.append(str("{\"name\":\"DEST_PORT\",\"value\":\"", if view.local { host } else { n }, "\"},{\"name\":\"DEST_IPS\","));
        if view.local { out.append("\"valueFrom\":{\"fieldRef\":{\"fieldPath\":\"status.hostIPs\"}}"); }
        else { out.append(str("\"value\":\"", targets, "\"")); }
        out.append("}],\"securityContext\":{\"capabilities\":{\"add\":[\"NET_ADMIN\"]}}}");
        if out.len > 15000 { return false; }
        port .= port.next;
    }
    return names.names.len > 0;
}
fn ds_manifest(ns: const u8[:], name: const u8[:], lb_ns: const u8[:], service: const u8[:], enabled: bool, image: const u8[:], out: u8[>..]&) -> i64 {
    if !lb_label(lb_ns) || image.len < 1 || image.len > 512 || !metadata_text(image) { return -1; }
    for c in image { if c <= 32 || c == 127 { return -1; } }
    var view = ServiceView { .. };
    let code = lb_service(ns, name, service, view);
    if code != 0 { return code; }
    let ds = lb_name(name, view.uid); if ds.len == 0 { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(service, nodes, decoded);
    if err.len > 0 { return -4; }
    let spec = json::member(root, "spec"); let meta = json::member(root, "metadata");
    let ann = json::member(meta, "annotations"); let labels = json::member(meta, "labels");
    if !metadata_map(ann) || !metadata_map(labels) { return -4; }
    let pool = text_of(labels, "svccontroller.k3s.cattle.io/lbpool");
    if pool.len > 0 && !metadata_component(pool) { return -4; }
    let priority, custom = json::as_string(json::member(ann, "svccontroller.k3s.cattle.io/priorityclassname"));
    if custom && priority.len != 0 && !node_name(priority) { return -4; }
    var ranges = str("");
    if !ds_ranges(spec, ann, contains(view.families, 16), ranges) { return -4; }
    let link = str("\"svccontroller.k3s.cattle.io/svcname\":\"", name, "\",\"svccontroller.k3s.cattle.io/svcnamespace\":\"", ns, "\"");
    var doc = str("{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSet\",\"metadata\":{\"name\":\"", ds, "\",\"namespace\":\"", lb_ns, "\",\"annotations\":{\"kense.io/service-uid\":\"", view.uid, "\"},\"labels\":{", link, ",\"svccontroller.k3s.cattle.io/nodeselector\":\"", if enabled { "true" } else { "false" }, "\"}},");
    doc.append(str("\"spec\":{\"selector\":{\"matchLabels\":{\"app\":\"", ds, "\"}},\"updateStrategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":{\"maxUnavailable\":1}},\"template\":{\"metadata\":{\"labels\":{\"app\":\"", ds, "\",", link, "}},\"spec\":{"));
    if !custom || priority.len > 0 { doc.append(str("\"priorityClassName\":\"", if custom { priority } else { "system-node-critical" }, "\",")); }
    if enabled { doc.append("\"nodeSelector\":{\"svccontroller.k3s.cattle.io/enablelb\":\"true\"},"); }
    if pool.len > 0 {
        doc.append("\"affinity\":{\"nodeAffinity\":{\"requiredDuringSchedulingIgnoredDuringExecution\":{\"nodeSelectorTerms\":[");
        doc.append(str("{\"matchExpressions\":[{\"key\":\"svccontroller.k3s.cattle.io/lbpool\",\"operator\":\"In\",\"values\":[\"", pool, "\"]}]},"));
        doc.append(str("{\"matchExpressions\":[{\"key\":\"lbpool.svccontroller.k3s.cattle.io/", pool, "\",\"operator\":\"In\",\"values\":[\"true\"]}]}]}}},"));
    }
    doc.append("\"serviceAccountName\":\"svclb\",\"automountServiceAccountToken\":false,\"securityContext\":{\"sysctls\":[");
    for i in view.families.len {
        if i > 0 { doc.push(44); }
        let field = if view.families[i] == 4 { "net.ipv4.ip_forward" } else { "net.ipv6.conf.all.forwarding" };
        doc.append(str("{\"name\":\"", field, "\",\"value\":\"1\"}"));
    }
    doc.append("]},\"tolerations\":[{\"key\":\"node-role.kubernetes.io/control-plane\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"},{\"key\":\"CriticalAddonsOnly\",\"operator\":\"Exists\"}");
    let extra, supplied = json::as_string(json::member(ann, "svccontroller.k3s.cattle.io/tolerations"));
    if supplied && !ds_tolerations(extra, doc) { return -4; }
    doc.append("],\"containers\":[");
    if !ds_containers(spec, view, image, ranges, doc) { return -4; }
    doc.append("]}}}}");
    if doc.len > 15000 { return -2; }
    out = copy(doc); return 0;
}

// Compare owned fields while allowing API defaults such as fieldRef.apiVersion.
recursive fn ds_equal(a: json::Node?, b: json::Node?, depth: i64) -> bool {
    guard a else { return false; }
    guard b else { return false; }
    if depth > 32 { return false; }
    match a.val {
        Str s => { let t, ok = json::as_string(b); return ok && s.s == t; },
        Bool x => { let y, ok = json::as_bool(b); return ok && x.v == y; },
        Int x => { let y, ok = json::as_i64(b); return ok && x.v == y; },
        Arr x => {
            match b.val { Arr y => { if x.count != y.count { return false; } }, _ => { return false; }, }
            var i = a.first; var j = b.first;
            while i {
                guard j else { return false; }
                if !ds_equal(i, j, depth + 1) { return false; }
                i .= i.next; j .= j.next;
            }
            return true;
        },
        Obj x => {
            if !object(b) { return false; }
            if a.key == "nodeSelector" || a.key == "matchLabels" || a.key == "affinity" {
                match b.val { Obj y => { if x.count != y.count { return false; } }, _ => { return false; }, }
            }
            for key in ["nodeSelector", "affinity", "priorityClassName", "valueFrom", "value", "tolerationSeconds", "effect", "key"] {
                if !present(json::member(a, key)) && present(json::member(b, key)) { return false; }
            }
            var i = a.first;
            while i {
                if !ds_equal(i, json::member(b, i.key), depth + 1) { return false; }
                i .= i.next;
            }
            return true;
        },
        _ => { return false; },
    }
}
root struct DaemonState { uid: u8[>..], revision: u8[>..], same: bool }
fn ds_inspect(ns: const u8[:], name: const u8[:], lb_ns: const u8[:], owner: const u8[:], desired: const u8[:], actual: const u8[:], state: DaemonState&) -> i64 {
    let ds = lb_name(name, owner);
    if ds.len == 0 || !token(owner, 128) || !lb_label(ns) || !lb_label(lb_ns) || actual.len > 1048576 || !metadata_text(actual) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(actual, nodes, decoded);
    if err.len != 0 || !object(root) || text_of(root, "apiVersion") != "apps/v1" || text_of(root, "kind") != "DaemonSet" { return -4; }
    let meta = json::member(root, "metadata"); let labels = json::member(meta, "labels"); let ann = json::member(meta, "annotations");
    if !object(meta) || !metadata_map(labels) || !metadata_map(ann) || !object(json::member(root, "spec")) { return -4; }
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    if !token(uid, 128) || !token(rv, 255) || present(json::member(meta, "deletionTimestamp")) { return -4; }
    if text_of(meta, "name") != ds || text_of(meta, "namespace") != lb_ns || text_of(ann, "kense.io/service-uid") != owner ||
        text_of(labels, "svccontroller.k3s.cattle.io/svcname") != name || text_of(labels, "svccontroller.k3s.cattle.io/svcnamespace") != ns { return -15; }
    var same = false;
    if desired.len > 0 {
        var tree: json::Node[>..] = []; var strings = str("");
        let want, error = json::parse(desired, tree, strings);
        if error.len != 0 || !object(want) { return -4; }
        same = ds_equal(want, root, 0);
    }
    let saved = str(rv); let id = str(uid); state.uid = copy(id); state.revision = copy(saved); state.same = same; return 0;
}
fn ds_request(state: const DaemonState&, manifest: const u8[:], enabled: bool) -> u8[>..] {
    if !token(state.uid, 128) || !token(state.revision, 255) { return str(""); }
    if manifest.len == 0 {
        return str("{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\",\"propagationPolicy\":\"Background\",\"preconditions\":{\"uid\":\"", state.uid, "\",\"resourceVersion\":\"", state.revision, "\"}}");
    }
    let at = find(manifest, ",\"spec\":");
    if at < 0 || at + 8 >= manifest.len - 1 { return str(""); }
    return str("[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"", state.uid, "\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"", state.revision, "\"},{\"op\":\"add\",\"path\":\"/metadata/labels/svccontroller.k3s.cattle.io~1nodeselector\",\"value\":\"", if enabled { "true" } else { "false" }, "\"},{\"op\":\"replace\",\"path\":\"/spec\",\"value\":", manifest[at + 8..manifest.len - 1], "}]");
}
// An empty retired UID reconciles a live Service. A full retired UID requests cleanup.
fn sync_daemon(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, ns: const u8[:], name: const u8[:], lb_ns: const u8[:], image: const u8[:], retired: const u8[:], changed: bool&) -> i64 {
    if !lb_label(ns) || !lb_label(name) || !lb_label(lb_ns) { return -1; }
    var owner = str(retired); var enabled = false; var manifest = str("");
    if retired.len == 0 {
        var svc = str(""); var list = str("");
        let read = lb_rpc(host, port, server, ms, trust, utc, identity, str("/api/v1/namespaces/", ns, "/services/", name), "", svc);
        if read != 200 { return read; }
        var view = ServiceView { .. };
        let parsed = lb_service(ns, name, svc, view); if parsed != 0 { return parsed; }
        owner = copy(view.uid);
        let listed = lb_rpc(host, port, server, ms, trust, utc, identity, "/api/v1/nodes?labelSelector=svccontroller.k3s.cattle.io%2Fenablelb", "", list);
        if listed != 200 { return listed; }
        if ds_selector(list, enabled) != 0 { return -4; }
        let built = ds_manifest(ns, name, lb_ns, svc, enabled, image, manifest); if built != 0 { return built; }
    }
    let ds = lb_name(name, owner); if ds.len == 0 || !token(owner, 128) { return -1; }
    let base = str("/apis/apps/v1/namespaces/", lb_ns, "/daemonsets"); let path = str(base, "/", ds);
    var actual = str(""); var state = DaemonState { .. };
    let code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", actual);
    if code == 404 {
        if retired.len > 0 { changed = false; return 0; }
    } else if code == 200 {
        let inspected = ds_inspect(ns, name, lb_ns, owner, manifest, actual, state); if inspected != 0 { return inspected; }
        if state.same { changed = false; return 0; }
    } else { return code; }
    let verb = if code == 404 { "POST" } else if retired.len > 0 { "DELETE" } else { "PATCH" };
    let data = if code == 404 { copy(manifest) } else { ds_request(state, manifest, enabled) };
    if data.len == 0 { return -4; }
    var response = str("");
    let status = ds_write(host, port, server, ms, trust, utc, identity, verb, if code == 404 { base[..] } else { path[..] }, data, response);
    if retired.len > 0 {
        if status != 200 && status != 202 && status != 404 { return status; }
        changed = status != 404; return 0;
    }
    if status != (if code == 404 { 201 } else { 200 }) { return status; }
    var confirmed = DaemonState { .. };
    if ds_inspect(ns, name, lb_ns, owner, manifest, response, confirmed) != 0 || !confirmed.same || (code == 200 && confirmed.uid != state.uid) { return -4; }
    changed = true; return 0;
}
fn ds_write(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, verb: const u8[:], path: const u8[:], data: const u8[:], response: u8[>..]&) -> i64 {
    if !node_name(server) || ms <= 0 || ms > 60000 || !node_anchor(trust, utc) || identity.leaf.len == 0 || kube_crypto_tls::client_scheme(identity.key) == 0 { return -7; }
    let fd = net::connect_tcp(host, port, ms); if fd <= 0 { return -1; }
    return kube_http_client::exchange(fd, server, verb, path, if verb == "PATCH" { "application/json-patch+json" } else { "application/json" }, data, 1048576, ms, response, true, trust, identity.leaf, identity.key, utc);
}

struct LBKey { ns: u8[..63] = "", name: u8[..63] = "", uid: u8[..128] = "" }
struct LBInventory { keys: LBKey[..256] = [] }
struct LBRound { services: i64 = 0, removed: i64 = 0, deployments: i64 = 0, statuses: i64 = 0, failures: i64 = 0, error: i64 = 0 }

fn lb_active(meta: json::Node?, spec: json::Node?) -> bool {
    return !present(json::member(meta, "deletionTimestamp")) && text_of(spec, "type") == "LoadBalancer" && !present(json::member(spec, "loadBalancerClass"));
}
fn lb_inventory(scope: const u8[:], lb_ns: const u8[:], data: const u8[:], daemons: bool, out: LBInventory&) -> i64 {
    if (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || data.len > 1048576 || !metadata_text(data) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len > 0 || !lb_list(root, if daemons { "DaemonSetList" } else { "ServiceList" }) { return -4; }
    let items = json::member(root, "items"); guard items else { return -4; }
    var draft = LBInventory { .. };
    let rc = lb_collect(scope, lb_ns, items, daemons, draft);
    if rc == 0 { out = draft; }
    return rc;
}
fn lb_collect(scope: const u8[:], lb_ns: const u8[:], items: json::Node?, daemons: bool, result: LBInventory&) -> i64 {
    guard items else { return -4; }
    var item = items.first;
    while item {
        let meta = json::member(item, "metadata"); let spec = json::member(item, "spec");
        if !object(item) || !object(meta) || !object(spec) || !token(text_of(meta, "uid"), 128) || !token(text_of(meta, "resourceVersion"), 255) { return -4; }
        var key = LBKey { .. };
        if daemons {
            let ann = json::member(meta, "annotations"); let labels = json::member(meta, "labels");
            if !metadata_map(ann) || !metadata_map(labels) || text_of(meta, "namespace") != lb_ns { return -4; }
            let owner = text_of(ann, "kense.io/service-uid");
            if owner.len == 0 || present(json::member(meta, "deletionTimestamp")) { item .= item.next; continue; }
            let ns = text_of(labels, "svccontroller.k3s.cattle.io/svcnamespace");
            let name = text_of(labels, "svccontroller.k3s.cattle.io/svcname");
            if scope.len > 0 && ns != scope { item .= item.next; continue; }
            if !lb_label(ns) || !lb_label(name) || !token(owner, 128) || owner.len < 8 || text_of(meta, "name") != lb_name(name, owner) || text_of(meta, "name").len == 0 { return -4; }
            key.ns = ns; key.name = name; key.uid = owner;
        } else {
            let ns = text_of(meta, "namespace"); let name = text_of(meta, "name"); let owner = text_of(meta, "uid");
            if !lb_label(ns) || !lb_label(name) || (scope.len > 0 && ns != scope) || text_of(spec, "type").len == 0 { return -4; }
            if !lb_active(meta, spec) { item .= item.next; continue; }
            if lb_name(name, owner).len == 0 { return -4; }
            key.ns = ns; key.name = name; key.uid = owner;
        }
        for prev in result.keys {
            if prev.ns == key.ns && prev.name == key.name && (!daemons || prev.uid == key.uid) { return -4; }
        }
        if result.keys.len >= 256 { return -2; }
        result.keys.push(key); item .= item.next;
    }
    return 0;
}
fn lb_retired(old: const LBKey&, current: const LBInventory&) -> bool {
    for key in current.keys {
        if key.ns == old.ns && key.name == old.name && key.uid == old.uid { return false; }
    }
    return true;
}
fn lb_confirm_retired(old: const LBKey&, code: i64, data: const u8[:]) -> i64 {
    if code == 404 { return 0; }
    if code != 200 { return if code < 0 || code >= 300 { code } else { -4 }; }
    if data.len > 1048576 || !metadata_text(data) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "kind") != "Service" || text_of(root, "apiVersion") != "v1" { return -4; }
    let meta = json::member(root, "metadata"); let spec = json::member(root, "spec");
    if !object(meta) || !object(spec) || text_of(meta, "namespace") != old.ns || text_of(meta, "name") != old.name || !token(text_of(meta, "resourceVersion"), 255) { return -4; }
    let uid = text_of(meta, "uid"); let kind = text_of(spec, "type");
    if !token(uid, 128) || lb_name(old.name, uid).len == 0 { return -4; }
    if uid != old.uid { return 0; }
    if kind == "ClusterIP" || kind == "NodePort" || kind == "ExternalName" { return 0; }
    if kind != "LoadBalancer" { return -4; }
    if text_of(meta, "deletionTimestamp").len > 0 || text_of(spec, "loadBalancerClass").len > 0 { return 0; }
    return -15;
}
fn lb_ensure(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, lb_ns: const u8[:], account: bool) -> i64 {
    if !lb_label(lb_ns) { return -1; }
    let base = if account { str("/api/v1/namespaces/", lb_ns, "/serviceaccounts") } else { str("/api/v1/namespaces") };
    let name = if account { "svclb" } else { lb_ns };
    let kind = if account { "ServiceAccount" } else { "Namespace" };
    let path = str(base, "/", name);
    var body = str("");
    var code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", body);
    if code == 404 {
        let doc = str("{\"apiVersion\":\"v1\",\"kind\":\"", kind, "\",\"metadata\":{\"name\":\"", name, "\"}}");
        var reply = str("");
        let status = ds_write(host, port, server, ms, trust, utc, identity, "POST", base, doc, reply);
        if status != 201 && status != 409 { return status; }
        body.clear(); code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", body);
    }
    if code != 200 { return code; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "kind") != kind || text_of(root, "apiVersion") != "v1" { return -4; }
    let meta = json::member(root, "metadata");
    if !object(meta) || text_of(meta, "name") != name || (account && text_of(meta, "namespace") != lb_ns) || present(json::member(meta, "deletionTimestamp")) { return -4; }
    return 0;
}

fn lb_failure(report: LBRound&, rc: i64) {
    if report.error == 0 { report.error = rc; }
    report.failures += 1;
}
fn lb_round(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], image: const u8[:], rootless: bool, report: LBRound&) -> i64 {
    return lb_reconcile(host, port, server, ms, trust, utc, identity, scope, lb_ns, image, rootless, "", report);
}
fn lb_reconcile(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], image: const u8[:], rootless: bool, only: const u8[:], report: LBRound&) -> i64 {
    if only.len > 0 && (!lb_label(only) || !lb_label(scope)) { return -1; }
    if (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || image.len == 0 || image.len > 512 || !metadata_text(image) { return -1; }
    for c in image { if c <= 32 || c == 127 { return -1; } }
    if only.len == 0 { for account in [false, true] {
        let rc = lb_ensure(host, port, server, ms, trust, utc, identity, lb_ns, account);
        if rc != 0 { return rc; }
    }
    }
    var existing = LBInventory { .. }; var live = LBInventory { .. };
    var ds = str(""); var services = str("");
    var ds_path = str("/apis/apps/v1/namespaces/", lb_ns, "/daemonsets?labelSelector=svccontroller.k3s.cattle.io%2Fsvcname");
    if only.len > 0 { ds_path.append(str("%3D", only, "%2Csvccontroller.k3s.cattle.io%2Fsvcnamespace%3D", scope)); }
    let status = lb_rpc(host, port, server, ms, trust, utc, identity, ds_path, "", ds);
    if status != 200 { return status; }
    let old = lb_inventory(scope, lb_ns, ds, true, existing); if old != 0 { return old; }
    var svc_path = if scope.len == 0 { str("/api/v1/services") } else { str("/api/v1/namespaces/", scope, "/services") };
    if only.len > 0 { svc_path.append(str("?fieldSelector=metadata.name%3D", only)); }
    let code = lb_rpc(host, port, server, ms, trust, utc, identity, svc_path, "", services);
    if code != 200 { return code; }
    let current = lb_inventory(scope, lb_ns, services, false, live); if current != 0 { return current; }
    if only.len > 0 {
        for k in existing.keys { if k.name != only || k.ns != scope { return -4; } }
        for k in live.keys { if k.name != only || k.ns != scope { return -4; } }
    }
    var result = LBRound { services: live.keys.len, .. };
    for key in existing.keys {
        if !lb_retired(key, live) { continue; }
        var body = str("");
        let path = str("/api/v1/namespaces/", key.ns, "/services/", key.name);
        let read = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", body);
        let check = lb_confirm_retired(key, read, body);
        if check != 0 { lb_failure(result, check); continue; }
        var changed = false;
        let rc = sync_daemon(host, port, server, ms, trust, utc, identity, key.ns, key.name, lb_ns, image, key.uid, changed);
        if rc != 0 { lb_failure(result, rc); continue; }
        if changed { result.removed += 1; }
    }
    for key in live.keys {
        var changed = false;
        let rc = sync_daemon(host, port, server, ms, trust, utc, identity, key.ns, key.name, lb_ns, image, "", changed);
        if rc != 0 { lb_failure(result, rc); continue; }
        if changed { result.deployments += 1; }
        var view = ServiceView { .. };
        let updated = sync_lb(host, port, server, ms, trust, utc, identity, key.ns, key.name, lb_ns, rootless, view, changed);
        if updated != 0 { lb_failure(result, updated); continue; }
        if changed { result.statuses += 1; }
    }
    report = result; return result.error;
}
fn lb_delay(interval: i64, prior: i64, rc: i64) -> i64 {
    if rc == 0 { return interval; }
    return min(60000, max(interval, min(60000, max(0, prior)) * 2));
}
fn run_lb(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], image: const u8[:], rootless: bool, interval: i64, rounds: i64, last: LBRound&) -> i64 {
    if interval < 50 || interval > 60000 || rounds < 0 || !node_name(server) || port < 1 || port > 65535 || ms <= 0 || ms > 60000 || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || image.len == 0 || image.len > 512 || !metadata_text(image) { return -1; }
    for c in image { if c <= 32 || c == 127 { return -1; } }
    var completed = 0; var delay = interval;
    loop {
        let stamp = timestamp(time_ns() / 1000, false);
        var utc: i64 = 0;
        for c in stamp { if c >= 48 && c <= 57 { utc = utc * 10 + c - 48; } }
        var report = LBRound { .. };
        let rc = lb_round(host, port, server, ms, trust, utc, identity, scope, lb_ns, image, rootless, report);
        if rc != 0 && report.failures == 0 { lb_failure(report, rc); }
        last = report;
        if rounds > 0 { completed += 1; if completed >= rounds { return rc; } }
        delay = lb_delay(interval, delay, rc);
        sleep_ms(delay);
    }
}

// Single worker. Events are applied between attempts, never during a write.
struct LBWork { ns: u8[..63] = "", name: u8[..63] = "", due: i64 = 0, delay: i64 = 0 }
struct LBQueue { jobs: LBWork[..512] = [], versions: i64[5] = [0; 5], reload: bool = true }
fn lb_add(q: LBQueue&, ns: const u8[:], name: const u8[:]) -> i64 {
    if !lb_label(ns) || !lb_label(name) { return -4; }
    for job in q.jobs { if job.ns == ns && job.name == name { return 0; } }
    if q.jobs.len == 512 { return -2; }
    var item = LBWork { .. }; item.ns = ns; item.name = name;
    q.jobs.push(item); return 0;
}
fn lb_ready(q: const LBQueue&, now: i64) -> i64 {
    if now < 0 { return -1; }
    for job, i in q.jobs { if job.due <= now { return i; } }
    return -1;
}
fn lb_done(q: LBQueue&, index: i64, now: i64, rc: i64) -> bool {
    if index < 0 || index >= q.jobs.len || now < 0 || now > 9223372036854715807 || q.jobs[index].due > now { return false; }
    var job = q.jobs[index];
    for i in index + 1..q.jobs.len { q.jobs[i - 1] = q.jobs[i]; }
    q.jobs.pop();
    if rc != 0 {
        job.delay = lb_delay(250, job.delay, rc); job.due = now + job.delay;
        q.jobs.push(job);
    }
    return true;
}
fn lb_kind(stream: i64) -> const u8[:] {
    if stream == 0 { return "Service"; }
    if stream == 1 { return "Pod"; }
    if stream == 2 { return "EndpointSlice"; }
    if stream == 3 { return "DaemonSet"; }
    if stream == 4 { return "Node"; }
    return "";
}
fn lb_version(stream: i64) -> const u8[:] {
    return if stream == 2 { "discovery.k8s.io/v1" } else if stream == 3 { "apps/v1" } else { "v1" };
}
fn lb_rv(meta: json::Node?) -> i64 {
    let rv = text_of(meta, "resourceVersion");
    if rv.len == 0 || rv.len > 19 || rv[0] == 48 { return -1; }
    for c in rv { if c < 48 || c > 57 { return -1; } }
    let n, ok = parse_int(rv);
    if !ok || n < 1 || str(n) != rv { return -1; }
    return n;
}
fn lb_event(q: LBQueue&, stream: i64, scope: const u8[:], lb_ns: const u8[:], data: const u8[:]) -> i64 {
    if stream < 0 || stream > 4 || !metadata_text(data) || data.len > 1048576 { return -4; }
    var tree: json::Node[>..] = []; var strings = str("");
    let root, err = json::parse(data, tree, strings);
    if err.len > 0 || !object(root) { return -4; }
    let op = text_of(root, "type"); let obj = json::member(root, "object");
    if !object(obj) { return -4; }
    if op == "ERROR" {
        let code, ok = json::as_i64(json::member(obj, "code"));
        if !ok || code < 400 || code > 599 { return -4; }
        return code;
    }
    if op != "ADDED" && op != "MODIFIED" && op != "DELETED" && op != "BOOKMARK" { return -4; }
    if text_of(obj, "kind") != lb_kind(stream) || text_of(obj, "apiVersion") != lb_version(stream) { return -4; }
    let meta = json::member(obj, "metadata");
    if !object(meta) { return -4; }
    let rv = lb_rv(meta); if rv < 1 || rv < q.versions[stream] { return -4; }
    if op != "BOOKMARK" {
        let labels = json::member(meta, "labels"); let ns = text_of(meta, "namespace"); let name = text_of(meta, "name");
        if !metadata_map(labels) || !node_name(name) || !token(text_of(meta, "uid"), 128) { return -4; }
        if stream == 4 {
            if ns.len != 0 { return -4; }
            q.reload = true;
        } else {
            if !lb_label(ns) { return -4; }
            let linked = stream == 1 || stream == 3;
            if linked && ns != lb_ns { return -4; }
            let target_ns = if linked { text_of(labels, "svccontroller.k3s.cattle.io/svcnamespace") } else { ns };
            let target = if linked { text_of(labels, "svccontroller.k3s.cattle.io/svcname") } else if stream == 2 { text_of(labels, "kubernetes.io/service-name") } else { name };
            if target_ns.len > 0 && target.len > 0 && (scope.len == 0 || scope == target_ns) {
                let rc = lb_add(q, target_ns, target); if rc != 0 { return rc; }
            }
        }
    }
    q.versions[stream] = rv; return 0;
}
fn lb_batch(q: LBQueue&, stream: i64, scope: const u8[:], lb_ns: const u8[:], status: i64, body: const u8[:]) -> i64 {
    if status != 200 { return if status >= 300 || status < 0 { status } else { -4 }; }
    if stream < 0 || stream > 4 || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || body.len > 1048576 { return -4; }
    var next = q;
    var start = 0;
    for c, i in body {
        if c != 10 { continue; }
        let line = trim(body[start..i]); start = i + 1;
        if line.len == 0 { continue; }
        let rc = lb_event(next, stream, scope, lb_ns, line);
        if rc != 0 { return rc; }
    }
    if start != body.len { return -4; }
    q = next; return 0;
}
fn lb_resource(stream: i64, scope: const u8[:], lb_ns: const u8[:]) -> u8[>..] {
    let prefix = if scope.len > 0 { str("/namespaces/", scope) } else { str("") };
    if stream == 0 { return str("/api/v1", prefix, "/services?"); }
    if stream == 1 { return str("/api/v1/namespaces/", lb_ns, "/pods?labelSelector=svccontroller.k3s.cattle.io%2Fsvcname&"); }
    if stream == 2 { return str("/apis/discovery.k8s.io/v1", prefix, "/endpointslices?"); }
    if stream == 3 { return str("/apis/apps/v1/namespaces/", lb_ns, "/daemonsets?labelSelector=svccontroller.k3s.cattle.io%2Fsvcname&"); }
    return str("/api/v1/nodes?");
}
fn lb_watermark(stream: i64, data: const u8[:]) -> i64 {
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "kind") != str(lb_kind(stream), "List") || text_of(root, "apiVersion") != lb_version(stream) { return -4; }
    let meta = json::member(root, "metadata"); if !object(meta) { return -4; }
    let items = json::member(root, "items"); guard items else { return -4; }
    match items.val { Arr => {}, _ => { return -4; }, }
    return lb_rv(meta);
}
struct LBPages {
    expired:   bool        = false,
    scope:     u8[..63]    = "", lb_ns: u8[..63] = "", stream: i64 = -1,
    inventory: LBInventory = LBInventory { .. },
    version:   i64         = 0, pages: i64 = 0, complete: bool = false,
    cursor:    u8[..2048]  = "", seen: u8[..64][..64] = [],
}
fn lb_page_query(limit: i64, cursor: const u8[:]) -> u8[>..] {
    if limit < 1 || limit > 256 || cursor.len > 2048 { return str(""); }
    var query = str("limit=", limit);
    if cursor.len > 0 {
        query.append("&continue=");
        let hex = "0123456789ABCDEF";
        for c in cursor {
            if c < 33 || c > 126 { return str(""); }
            if ascii::is_alnum(c) || c == 45 || c == 46 || c == 95 || c == 126 { query.push(c); }
            else { query.push(37); query.push(hex[c >> 4]); query.push(hex[c & 15]); }
        }
    }
    return query;
}
// An incomplete snapshot is private to this traversal. Never use tokens from a 410 response.
fn lb_page(state: LBPages&, scope: const u8[:], lb_ns: const u8[:], stream: i64, requested: const u8[:], code: i64, data: const u8[:]) -> i64 {
    if state.expired || state.complete || requested != state.cursor[..] || (stream != 0 && stream != 3) || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) { return -1; }
    if state.pages > 0 && (state.scope != scope || state.lb_ns != lb_ns || state.stream != stream) { return -1; }
    if code == 410 { state.expired = true; return 410; }
    if code != 200 { return if code >= 300 || code < 0 { code } else { -4 }; }
    if state.pages >= 64 || data.len > 1048576 || !metadata_text(data) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "kind") != str(lb_kind(stream), "List") || text_of(root, "apiVersion") != lb_version(stream) { return -4; }
    let meta = json::member(root, "metadata"); if !object(meta) { return -4; }
    let version = lb_rv(meta);
    if version < 1 || (state.pages > 0 && version != state.version) { return -4; }
    let token, ok = json::as_string(json::member(meta, "continue"));
    if (!ok && present(json::member(meta, "continue"))) || lb_page_query(1, token).len == 0 { return -4; }
    var hash: u8[..64] = "";
    if token.len > 0 {
        if state.pages >= 63 { return -2; }
        hash.append(kube_digest_sha2::sha256_hex(token));
        for seen in state.seen { if seen == hash { return -4; } }
    }
    let items = json::member(root, "items"); guard items else { return -4; }
    match items.val { Arr => {}, _ => { return -4; }, }
    var draft = state.inventory;
    let rc = lb_collect(scope, lb_ns, items, stream == 3, draft); if rc != 0 { return rc; }
    state.scope = scope; state.lb_ns = lb_ns; state.stream = stream;
    state.inventory = draft; state.pages += 1; state.version = version; state.cursor = token;
    state.complete = token.len == 0;
    if !state.complete { state.seen.push(hash); }
    return 0;
}
fn lb_scan(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], stream: i64, limit: i64, out: LBPages&) -> i64 {
    if (stream != 0 && stream != 3) || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || limit < 1 || limit > 256 { return -1; }
    var stage = LBPages { .. };
    while !stage.complete {
        let cursor = str(stage.cursor);
        let path = str(lb_resource(stream, scope, lb_ns), lb_page_query(limit, cursor));
        var data = str("");
        let code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", data);
        let rc = lb_page(stage, scope, lb_ns, stream, cursor, code, data); if rc != 0 { return rc; }
    }
    out = stage; return 0;
}
// Capture dependent resource cursors before queuing every current or retired Service.
fn lb_seed(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], q: LBQueue&, limit: i64 = 64) -> i64 {
    if limit < 1 || limit > 256 || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) { return -1; }
    for account in [false, true] {
        let rc = lb_ensure(host, port, server, ms, trust, utc, identity, lb_ns, account);
        if rc != 0 { return rc; }
    }
    var next = LBQueue { reload: false, .. };
    for stream in [1, 2, 4, 3, 0] {
        if stream == 0 || stream == 3 {
            var pages = LBPages { .. };
            let rc = lb_scan(host, port, server, ms, trust, utc, identity, scope, lb_ns, stream, limit, pages);
            if rc != 0 { return rc; }
            next.versions[stream] = pages.version;
            for key in pages.inventory.keys {
                let added = lb_add(next, key.ns, key.name); if added != 0 { return added; }
            }
        } else {
            let path = str(lb_resource(stream, scope, lb_ns), "limit=1");
            var data = str("");
            let code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", data);
            if code != 200 { return code; }
            let rv = lb_watermark(stream, data); if rv < 1 { return -4; }
            next.versions[stream] = rv;
        }
    }
    for i in next.jobs.len {
        for old in q.jobs {
            if old.ns == next.jobs[i].ns && old.name == next.jobs[i].name { next.jobs[i] = old; break; }
        }
    }
    q = next; return 0;
}
fn lb_watch(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], utc: i64, identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], stream: i64, q: LBQueue&) -> i64 {
    if stream < 0 || stream > 4 || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || q.versions[stream] < 1 || q.reload { return -1; }
    let path = str(lb_resource(stream, scope, lb_ns), "watch=true&allowWatchBookmarks=true&timeoutSeconds=1&resourceVersion=", q.versions[stream]);
    var body = str("");
    let code = lb_rpc(host, port, server, ms, trust, utc, identity, path, "", body);
    let rc = lb_batch(q, stream, scope, lb_ns, code, body);
    if rc == 410 || rc == -2 || rc == -4 { q.reload = true; }
    return rc;
}
fn lb_now() -> i64 {
    let stamp = timestamp(time_ns() / 1000, false);
    var utc: i64 = 0;
    for c in stamp { if c >= 48 && c <= 57 { utc = utc * 10 + c - 48; } }
    return utc;
}
fn lb_drain(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], identity: const NodeIdentity&, lb_ns: const u8[:], image: const u8[:], rootless: bool, q: LBQueue&, report: LBRound&) -> i64 {
    if q.reload { return -1; }
    var result = LBRound { .. };
    let now = clock_ns() / 1000000;
    for attempt in q.jobs.len {
        let index = lb_ready(q, now); if index < 0 { break; }
        let key = q.jobs[index];
        var item = LBRound { .. };
        let rc = lb_reconcile(host, port, server, ms, trust, lb_now(), identity, key.ns, lb_ns, image, rootless, key.name, item);
        if !lb_done(q, index, clock_ns() / 1000000, rc) { return -4; }
        result.services += item.services; result.deployments += item.deployments; result.removed += item.removed; result.statuses += item.statuses;
        if rc != 0 { lb_failure(result, rc); }
    }
    report = result; return result.error;
}
// Durable mode requires a private directory and one controller per directory.
struct LBProgress { queue: LBQueue = LBQueue { .. }, stream: i64 = 0, seeded: i64 = 0 }
fn lb_binding(server: const u8[:], port: i32, trust: const u8[:], cluster: const u8[:], scope: const u8[:], lb_ns: const u8[:], image: const u8[:], rootless: bool) -> u8[>..] {
    if !node_name(server) || port < 1 || port > 65535 || trust.len == 0 || !token(cluster, 128) || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || image.len < 1 || image.len > 512 { return str(""); }
    return kube_digest_sha2::sha256_hex(str("lb-v1 ", server, " ", port, " ", kube_digest_sha2::sha256_hex(trust), " ", cluster, " ", scope, " ", lb_ns, " ", kube_digest_sha2::sha256_hex(image), " ", if rootless { "1" } else { "0" }));
}
fn lb_cluster(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], identity: const NodeIdentity&, out: u8[>..]&) -> i64 {
    var data = str("");
    let code = lb_rpc(host, port, server, ms, trust, lb_now(), identity, "/api/v1/namespaces/kube-system", "", data);
    if code != 200 { return code; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(data, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "kind") != "Namespace" || text_of(root, "apiVersion") != "v1" { return -4; }
    let meta = json::member(root, "metadata"); let uid = text_of(meta, "uid");
    if !object(meta) || text_of(meta, "name") != "kube-system" || !token(uid, 128) || present(json::member(meta, "deletionTimestamp")) { return -4; }
    let name = str(uid); out = copy(name); return 0;
}
fn lb_num(text: const u8[:], limit: i64) -> i64 {
    if text.len == 0 || text.len > 19 { return -1; }
    let n, ok = parse_int(text);
    if !ok || n < 0 || n > limit || str(n) != text { return -1; }
    return n;
}
fn lb_pack(state: const LBProgress&, binding: const u8[:], wall: i64, mono: i64) -> u8[>..] {
    if binding.len != 64 || !token(binding, 64) || wall <= 0 || mono < 0 || state.seeded < 0 || state.seeded > mono || state.stream < 0 || state.stream >= 5 { return str(""); }
    let q = state.queue;
    var data = str("KLB1 ", binding, " ", wall, " ", min(60000, mono - state.seeded), " ", if q.reload { "1" } else { "0" }, " ", state.stream, " ", q.jobs.len);
    for v in q.versions { if v <= 0 { return str(""); } data.append(str(" ", v)); }
    for job, i in q.jobs {
        if !lb_label(job.ns) || !lb_label(job.name) || job.delay < 0 || job.delay > 60000 || job.due < 0 || job.due - mono > job.delay { return str(""); }
        for j in i { if q.jobs[j].ns == job.ns && q.jobs[j].name == job.name { return str(""); } }
        data.append(str("\n", job.ns, " ", job.name, " ", job.delay, " ", max(0, job.due - mono)));
    }
    return str(kube_digest_sha2::sha256_hex(data), "\n", data);
}
fn lb_unpack(wire: const u8[:], binding: const u8[:], wall: i64, mono: i64, out: LBProgress&) -> bool {
    if wire.len < 66 || wire.len > 81920 || binding.len != 64 || !token(binding, 64) || wall <= 0 || mono < 0 || mono > 9223372036854715807 { return false; }
    let digest, data, ok = split_once(wire, 10);
    if !ok || digest != kube_digest_sha2::sha256_hex(data) { return false; }
    let rows = split(data, 10); if rows.len == 0 || rows.len > 513 { return false; }
    let fields = split(rows[0], 32);
    if fields.len != 12 || fields[0] != "KLB1" || fields[1] != binding { return false; }
    let saved = lb_num(fields[2], 9223372036854775807); let age = lb_num(fields[3], 60000);
    let reload = lb_num(fields[4], 1); let stream = lb_num(fields[5], 4); let count = lb_num(fields[6], 512);
    if saved <= 0 || age < 0 || reload < 0 || stream < 0 || count != rows.len - 1 { return false; }
    let elapsed = min(60000, max(0, wall - saved)); let total = age + elapsed;
    var stage = LBProgress { stream: stream, seeded: max(0, mono - total), .. };
    stage.queue.reload = reload == 1 || total >= 60000 || total > mono || saved > wall;
    for i in 5 {
        let v = lb_num(fields[7 + i], 9223372036854775807);
        if v < 1 { return false; }
        stage.queue.versions[i] = v;
    }
    for i in count {
        let parts = split(rows[i + 1], 32);
        if parts.len != 4 { return false; }
        let delay = lb_num(parts[2], 60000); let left = lb_num(parts[3], delay);
        if left < 0 || lb_add(stage.queue, parts[0], parts[1]) != 0 || stage.queue.jobs.len != i + 1 { return false; }
        stage.queue.jobs[i].delay = delay;
        stage.queue.jobs[i].due = mono + max(0, left - elapsed);
    }
    out = stage; return true;
}
fn lb_save(root: const u8[:], binding: const u8[:], state: const LBProgress&) -> i64 {
    if !kube_storage_checkpoint::trusted_directory(root) { return -8; }
    let path = str(root, "/servicelb.state"); let kind = stat_kind(path, false);
    if kind != 0 && kind != 1 { return -8; }
    let wire = lb_pack(state, binding, time_ns() / 1000000, clock_ns() / 1000000);
    if wire.len == 0 || !write_file_atomic(path, wire) { return -8; }
    return 0;
}
fn lb_restore(root: const u8[:], binding: const u8[:], out: LBProgress&) -> i64 {
    if !kube_storage_checkpoint::trusted_directory(root) || binding.len != 64 || !token(binding, 64) { return -8; }
    let path = str(root, "/servicelb.state"); let kind = stat_kind(path, false);
    if kind == 0 { out = LBProgress { .. }; return 0; }
    var wire = str("");
    if kind != 1 || stat_size(path, false) > 81920 || !read_file(path, wire) || !lb_unpack(wire, binding, time_ns() / 1000000, clock_ns() / 1000000, out) { return -8; }
    return 0;
}
fn run_lb_events(host: const u8[:], port: i32, server: const u8[:], ms: i32, trust: const u8[:], identity: const NodeIdentity&, scope: const u8[:], lb_ns: const u8[:], image: const u8[:], rootless: bool, steps: i64, last: LBRound&, root: const u8[:] = "") -> i64 {
    if steps < 0 || ms < 1500 || ms > 60000 || !node_name(server) || port < 1 || port > 65535 || (scope.len > 0 && !lb_label(scope)) || !lb_label(lb_ns) || image.len == 0 || image.len > 512 || !metadata_text(image) { return -1; }
    for c in image { if c <= 32 || c == 127 { return -1; } }
    var state = LBProgress { .. }; var binding = str(""); var completed = 0; var delay = 250;
    if root.len > 0 {
        var uid = str("");
        let code = lb_cluster(host, port, server, ms, trust, identity, uid);
        if code != 0 { return code; }
        binding = lb_binding(server, port, trust, uid, scope, lb_ns, image, rootless);
        if lb_restore(root, binding, state) != 0 { return -8; }
    }
    loop {
        let refresh = state.queue.reload || clock_ns() / 1000000 - state.seeded >= 60000;
        var code = 0;
        if refresh {
            state.queue.reload = true;
            code = lb_seed(host, port, server, ms, trust, lb_now(), identity, scope, lb_ns, state.queue);
            if code == 0 { state.seeded = clock_ns() / 1000000; }
        } else {
            code = lb_watch(host, port, server, ms, trust, lb_now(), identity, scope, lb_ns, state.stream, state.queue);
            state.stream = (state.stream + 1) % 5;
        }
        if root.len > 0 && state.queue.versions[0] > 0 && lb_save(root, binding, state) != 0 { return -8; }
        var result = LBRound { .. };
        if !state.queue.reload {
            let rc = lb_drain(host, port, server, ms, trust, identity, lb_ns, image, rootless, state.queue, result);
            if rc != 0 && result.failures == 0 { lb_failure(result, rc); }
        }
        if root.len > 0 && !state.queue.reload && lb_save(root, binding, state) != 0 { return -8; }
        if code != 0 { lb_failure(result, code); }
        last = result;
        if steps > 0 { completed += 1; if completed == steps { return result.error; } }
        if code != 0 { delay = lb_delay(250, delay, code); sleep_ms(delay); } else { delay = 250; }
    }
}

// The Addon records the most recent successful application of a manifest.
struct AddonClient {
    host: u8[..253], port: i32, server: u8[..253], trust: u8[..16384], identity: NodeIdentity, ms: i32 = 5000,
}
struct Addon {
    name:     u8[..63] = "", source: u8[..4096] = "", uid: u8[..128] = "", revision: u8[..255] = "",
    checksum: u8[..64] = "", kinds: u8[..8192] = "", annotations: bool = false,
}
fn addon_name(source: const u8[:]) -> u8[>..] {
    if source.len == 0 || source.len > 4096 || !metadata_text(source) { return str(""); }
    var start = 0;
    for i in source.len {
        if source[i] < 32 || source[i] == 127 { return str(""); }
        if source[i] == '/' { start = i + 1; }
    }
    let name, rest, has = split_once(source[start..], '.');
    if !lb_label(name) { return str(""); }
    return str(name);
}
fn addon_kinds(kinds: const u8[:]) -> bool {
    if kinds.len > 8192 { return false; }
    if kinds.len == 0 { return true; }
    if ends_with(kinds, ";") { return false; }
    for entry in split(kinds, ';') {
        let api, kind, sep = split_once(entry, ", Kind=");
        let group, version, slash = split_once(api, '/');
        if !sep || !slash || (group.len > 0 && !node_name(group)) || !lb_label(version) || kind.len < 1 || kind.len > 63 { return false; }
        for ch in kind { if !ascii::is_alnum(ch) { return false; } }
    }
    return true;
}
fn addon_digest(sum: const u8[:]) -> bool {
    if sum.len != 64 { return false; }
    for c in sum { if !ascii::is_digit(c) && !(c >= 'a' && c <= 'f') { return false; } }
    return true;
}
fn addon_decode(source: const u8[:], body: const u8[:], out: Addon&) -> bool {
    let name = addon_name(source);
    if name.len == 0 || body.len > 1048576 || !metadata_text(body) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len != 0 || !object(root) || text_of(root, "apiVersion") != "k3s.cattle.io/v1" || text_of(root, "kind") != "Addon" { return false; }
    let meta = json::member(root, "metadata"); let spec = json::member(root, "spec");
    if !object(meta) || !object(spec) || text_of(meta, "namespace") != "kube-system" || text_of(meta, "name") != name[..] || present(json::member(meta, "deletionTimestamp")) { return false; }
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    let ann = json::member(meta, "annotations");
    if !token(uid, 128) || !token(rv, 255) || !metadata_map(ann) || text_of(spec, "source") != source { return false; }
    let sum = text_of(spec, "checksum"); let kinds = text_of(ann, "addon.k3s.cattle.io/gvks");
    let field = json::member(spec, "checksum");
    if field { let raw, ok = json::as_string(field); if !ok || (raw.len > 0 && !addon_digest(raw)) { return false; } }
    if !addon_kinds(kinds) { return false; }
    out = Addon { name, source, uid, rv, sum, kinds, present(ann) };
    return true;
}
fn addon_base() -> const u8[:] { return "/apis/k3s.cattle.io/v1/namespaces/kube-system/addons"; }
fn addon_io(c: const AddonClient&, verb: const u8[:], path: const u8[:], data: const u8[:], body: u8[>..]&) -> i64 {
    return ds_write(c.host, c.port, c.server, c.ms, c.trust, lb_now(), c.identity, verb, path, data, body);
}
fn addon_open(c: const AddonClient&, source: const u8[:], create: bool, out: Addon&) -> i64 {
    let name = addon_name(source); if name.len == 0 { return -4; }
    var body = str("");
    let code = addon_io(c, "GET", str(addon_base(), "/", name), "", body);
    if code == 404 && create {
        var data = str("{\"apiVersion\":\"k3s.cattle.io/v1\",\"kind\":\"Addon\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"", name, "\"},\"spec\":{\"source\":");
        json::format_string(data, source); data.append("}}"); body.clear();
        let written = addon_io(c, "POST", addon_base(), data, body);
        if written != 201 { return written; }
    } else if code != 200 { return code; }
    if !addon_decode(source, body, out) { return -4; }
    return 0;
}
fn addon_current(a: const Addon&, manifest: const u8[:]) -> bool {
    return a.checksum.len == 64 && a.checksum[..] == kube_digest_sha2::sha256_hex(manifest);
}
fn addon_valid(a: const Addon&) -> bool {
    return a.name.len > 0 && addon_name(a.source) == a.name[..] && token(a.uid, 128) && token(a.revision, 255);
}
fn addon_patch(a: const Addon&, manifest: const u8[:], kinds: const u8[:], applied: bool) -> u8[>..] {
    if !applied || !addon_valid(a) || !addon_kinds(kinds) { return str(""); }
    var data = str("[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"", a.uid, "\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"", a.revision, "\"},{\"op\":\"test\",\"path\":\"/spec/source\",\"value\":");
    json::format_string(data, a.source); data.push('}');
    if !a.annotations { data.append(",{\"op\":\"add\",\"path\":\"/metadata/annotations\",\"value\":{}}"); }
    data.append(str(",{\"op\":\"add\",\"path\":\"/metadata/annotations/addon.k3s.cattle.io~1gvks\",\"value\":\"", kinds, "\"},{\"op\":\"add\",\"path\":\"/spec/checksum\",\"value\":\"", kube_digest_sha2::sha256_hex(manifest), "\"}]"));
    if data.len > 16384 { return str(""); }
    return data;
}
fn addon_commit(c: const AddonClient&, a: Addon&, manifest: const u8[:], kinds: const u8[:], applied: bool) -> i64 {
    let patch = addon_patch(a, manifest, kinds, applied);
    if patch.len == 0 { return -4; }
    var body = str("");
    let status = addon_io(c, "PATCH", str(addon_base(), "/", a.name), patch, body);
    if status != 200 { return status; }
    var next = Addon { .. };
    if !addon_decode(a.source, body, next) || next.uid[..] != a.uid[..] || next.kinds[..] != kinds || !addon_current(next, manifest) { return -4; }
    a = next; return 0;
}
fn addon_delete(c: const AddonClient&, a: const Addon&) -> i64 {
    if !addon_valid(a) { return -4; }
    let data = str("{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\",\"preconditions\":{\"uid\":\"", a.uid, "\",\"resourceVersion\":\"", a.revision, "\"}}");
    var body = str(""); let status = addon_io(c, "DELETE", str(addon_base(), "/", a.name), data, body);
    if status == 200 || status == 202 || status == 404 { return 0; }
    return status;
}

// A single kube-system ConfigMap per Addon. Reject extra desired fields
// instead of acknowledging parts of a manifest that were not applied.
fn addon_map_fields(root: json::Node?, name: const u8[:], desired: bool) -> bool {
    guard root else { return false; }
    let meta = json::member(root, "metadata"); guard meta else { return false; }
    if !object(root) || !object(meta) || text_of(root, "kind") != "ConfigMap" || text_of(root, "apiVersion") != "v1" { return false; }
    if text_of(meta, "name") != name || text_of(meta, "namespace") != "kube-system" || !lb_label(name) { return false; }
    if desired {
        var item = root.first;
        while item {
            if item.key != "apiVersion" && item.key != "kind" && item.key != "metadata" && item.key != "data" { return false; }
            item .= item.next;
        }
        var field = meta.first;
        while field {
            if field.key != "name" && field.key != "namespace" { return false; }
            field .= field.next;
        }
    }
    return !present(json::member(meta, "deletionTimestamp")) && !present(json::member(root, "binaryData"));
}
fn addon_map_data(name: const u8[:], manifest: const u8[:]) -> u8[>..] {
    if manifest.len > 16384 || !metadata_text(manifest) { return str(""); }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(manifest, nodes, decoded);
    if err.len != 0 || !addon_map_fields(root, name, true) { return str(""); }
    let data = json::member(root, "data"); guard data else { return str(""); }
    if !metadata_map(data) || !data.first { return str(""); }
    var doc = str("{"); var item = data.first;
    while item {
        if item.key.len == 0 || item.key.len > 253 || starts_with(item.key, "..") || item.key == "." { return str(""); }
        for c in item.key { if !ascii::is_alnum(c) && c != '-' && c != '_' && c != '.' { return str(""); } }
        let value, ok = json::as_string(item); if !ok { return str(""); }
        if doc.len > 1 { doc.push(','); }
        json::format_string(doc, item.key); doc.push(':'); json::format_string(doc, value);
        item .= item.next;
    }
    doc.push('}'); return doc;
}
struct AddonMap { uid: u8[..128] = "", revision: u8[..255] = "", same: bool = false }
fn addon_map_inspect(a: const Addon&, actual: const u8[:], data: const u8[:], out: AddonMap&) -> bool {
    if !addon_valid(a) || actual.len > 1048576 || !metadata_text(actual) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(actual, nodes, decoded);
    if err.len != 0 || !addon_map_fields(root, a.name, false) { return false; }
    let meta = json::member(root, "metadata"); let refs = json::member(meta, "ownerReferences"); guard refs else { return false; }
    match refs.val { Arr => {}, _ => { return false; }, }
    let owner = refs.first; guard owner else { return false; }
    if owner.next || !object(owner) || text_of(owner, "apiVersion") != "k3s.cattle.io/v1" || text_of(owner, "kind") != "Addon" || text_of(owner, "uid") != a.uid[..] || text_of(owner, "name") != a.name[..] { return false; }
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    if !token(uid, 128) || !token(rv, 255) { return false; }
    let fields = json::member(root, "data"); if !metadata_map(fields) { return false; }
    var tree: json::Node[>..] = []; var strings = str(""); let desired, error = json::parse(data, tree, strings);
    if error.len > 0 || !object(desired) { return false; }
    let same = ds_equal(fields, desired, 0) && ds_equal(desired, fields, 0);
    out = AddonMap { uid, rv, same }; return true;
}
fn sync_addon_map(c: const AddonClient&, source: const u8[:], manifest: const u8[:], force: bool, out: Addon&) -> i64 {
    let data = addon_map_data(addon_name(source), manifest);
    if data.len == 0 { return -4; }
    var a = Addon { .. };
    let opened = addon_open(c, source, true, a); if opened != 0 { return opened; }
    let kinds = "/v1, Kind=ConfigMap";
    if a.kinds.len > 0 && a.kinds[..] != kinds { return -4; }
    let current = addon_current(a, manifest) && a.kinds[..] == kinds;
    if !force && current { out = a; return 0; }
    let base = "/api/v1/namespaces/kube-system/configmaps"; let path = str(base, "/", a.name);
    var body = str(""); let read = addon_io(c, "GET", path, "", body);
    var state = AddonMap { .. }; var payload = str("");
    if read == 404 {
        payload = str("{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"", a.name, "\",\"namespace\":\"kube-system\",\"ownerReferences\":[{\"apiVersion\":\"k3s.cattle.io/v1\",\"kind\":\"Addon\",\"name\":\"", a.name, "\",\"uid\":\"", a.uid, "\"}]},\"data\":", data, "}");
    } else if read == 200 {
        if !addon_map_inspect(a, body, data, state) { return -4; }
        if !state.same {
            payload = str("[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"", state.uid, "\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"", state.revision, "\"},{\"op\":\"add\",\"path\":\"/data\",\"value\":", data, "}]");
        }
    } else { return read; }
    if payload.len > 0 {
        var response = str("");
        let code = addon_io(c, if read == 404 { "POST" } else { "PATCH" }, if read == 404 { base } else { path[..] }, payload, response);
        if code != (if read == 404 { 201 } else { 200 }) { return code; }
        var saved = AddonMap { .. };
        if !addon_map_inspect(a, response, data, saved) || !saved.same || (read == 200 && saved.uid[..] != state.uid[..]) { return -4; }
    }
    if !current {
        let updated = addon_commit(c, a, manifest, kinds, true); if updated != 0 { return updated; }
    }
    out = a; return 0;
}

// Cluster-scoped K3s snapshot inventory. All times are Unix seconds.
struct SnapshotFile {
    file:    u8[..255] = "", node: u8[..63] = "", location: u8[..2048] = "",
    bucket:  u8[..63]  = "", prefix: u8[..1024] = "", compressed: bool = false,
    created: i64       = 0, size: i64 = 0, ready: bool = false, message: u8[..1024] = "",
}
struct SnapshotRecord {
    uid:       u8[..128] = "", revision: u8[..255] = "", resource: u8[..253] = "", registered: i64 = 0,
    failed_at: i64       = 0, file: SnapshotFile = SnapshotFile { .. },
}
fn snapshot_segment(text: const u8[:]) -> bool {
    if text.len == 0 || text[..] == "." || text[..] == ".." || !metadata_text(text) { return false; }
    for ch in text { if ch < 32 || ch == 127 || ch == '/' || ch == '\\' { return false; } }
    return true;
}
fn snapshot_name(f: const SnapshotFile&) -> u8[>..] {
    if !node_name(f.node) || !snapshot_segment(f.file) || f.created < 1 || f.created > 253402300799 { return str(""); }
    if f.compressed != ends_with(f.file, ".zip") { return str(""); }
    let remote = f.bucket.len > 0;
    if remote {
        if !node_name(f.bucket) || ends_with(f.prefix, "/") { return str(""); }
        if f.prefix.len > 0 { for part in split(f.prefix, '/') { if !snapshot_segment(part) { return str(""); } } }
        let uri = str("s3://", f.bucket, "/", f.prefix, if f.prefix.len > 0 { "/" } else { "" }, f.file);
        if f.location[..] != uri[..] { return str(""); }
    } else {
        if f.prefix.len != 0 || f.node[..] == "s3" { return str(""); }
        if f.location.len > 0 {
            if !starts_with(f.location, "file:///") || !ends_with(f.location, str("/", f.file)) { return str(""); }
            for part in split(f.location[8..], '/') { if !snapshot_segment(part) { return str(""); } }
        } else if f.ready { return str(""); }
    }
    var base = str("");
    for ch in f.file { base.push(if ch >= 65 && ch <= 90 { ch + 32 } else { ch }); }
    var valid = base.len <= 240 && segment(base);
    for part in split(base, '.') {
        if part.len == 0 || part[0] == '-' || part[part.len - 1] == '-' { valid = false; }
    }
    if !valid {
        let short, rest, found = split_once(f.node, '.');
        base = str("etcd-snapshot-", short, "-", f.created, if f.compressed { ".zip" } else { "" });
    }
    let digest = kube_digest_sha2::sha256_hex(str(f.node, f.location));
    return str(if remote { "s3-" } else { "local-" }, base, "-", digest[..6]);
}
fn snapshot_base() -> const u8[:] { return "/apis/k3s.cattle.io/v1/etcdsnapshotfiles"; }
fn snapshot_status(f: const SnapshotFile&) -> u8[>..] {
    if f.created < 1 || f.created > 253402300799 || f.size < 0 || !metadata_text(f.message) || (f.ready && (f.message.len > 0 || f.size == 0)) { return str(""); }
    let when = timestamp(f.created * 1000000, false);
    var data = str("{\"creationTime\":\"", when, "\",\"readyToUse\":", if f.ready { "true" } else { "false" }, ",\"size\":\"", f.size, "\"");
    if f.message.len > 0 {
        data.append(str(",\"error\":{\"time\":\"", when, "\",\"message\":")); json::format_string(data, f.message); data.push('}');
    }
    data.push('}'); return data;
}
fn snapshot_document(f: const SnapshotFile&, extra: const u8[:] = "") -> u8[>..] {
    let name = snapshot_name(f); let state = snapshot_status(f);
    if name.len == 0 || state.len == 0 { return str(""); }
    var data = str("{\"apiVersion\":\"k3s.cattle.io/v1\",\"kind\":\"ETCDSnapshotFile\",\"metadata\":{\"name\":\"", name, "\",\"labels\":{\"etcd.k3s.cattle.io/snapshot-storage-node\":\"", if f.bucket.len == 0 { f.node[..] } else { "s3" }, "\"}},\"spec\":{\"snapshotName\":");
    json::format_string(data, f.file); data.append(str(",\"nodeName\":\"", f.node, "\",\"location\":")); json::format_string(data, f.location);
    if extra.len > 0 {
        if extra.len > 8192 || !metadata_text(extra) { return str(""); }
        var nodes: json::Node[>..] = []; var decoded = str("");
        let doc, err = json::parse(extra, nodes, decoded);
        if err.len > 0 || !object(doc) || !metadata_map(doc) { return str(""); }
        data.append(",\"metadata\":"); data.append(extra);
    }
    if f.bucket.len > 0 {
        data.append(str(",\"s3\":{\"bucket\":\"", f.bucket, "\",\"prefix\":")); json::format_string(data, f.prefix); data.push('}');
    }
    data.append(str("},\"status\":", state, "}")); return data;
}
fn snapshot_bytes(value: json::Node?) -> i64 {
    let number, numeric = json::as_i64(value); if numeric { return if number >= 0 { number } else { -1 }; }
    let text, ok = json::as_string(value); if !ok || text.len == 0 || text.len > 21 { return -1; }
    var n = 0; var pos = 0;
    while pos < text.len && ascii::is_digit(text[pos]) {
        let digit: i64 = text[pos] - 48;
        if n > (9223372036854775807 - digit) / 10 { return -1; }
        n = n * 10 + digit; pos += 1;
    }
    if pos == 0 { return -1; }
    if pos == text.len { return n; }
    let unit = text[pos..]; let suffixes = ["k", "M", "G", "T", "P", "E", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei"];
    for i in 12 {
        if unit != suffixes[i] { continue; }
        let factor = if i < 6 { 1000 } else { 1024 };
        for j in (i % 6) + 1 { if n > 9223372036854775807 / factor { return -1; } n *= factor; }
        return n;
    }
    return -1;
}
fn snapshot_decode(body: const u8[:], out: SnapshotRecord&) -> bool {
    if body.len > 1048576 || !metadata_text(body) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    return err.len == 0 && snapshot_item(root, false, out);
}
fn snapshot_item(root: json::Node?, listed: bool, out: SnapshotRecord&) -> bool {
    if !object(root) { return false; }
    if (!listed || json::member(root, "apiVersion")) && text_of(root, "apiVersion") != "k3s.cattle.io/v1" { return false; }
    if (!listed || json::member(root, "kind")) && text_of(root, "kind") != "ETCDSnapshotFile" { return false; }
    let meta = json::member(root, "metadata"); let spec = json::member(root, "spec"); let status = json::member(root, "status");
    if !object(meta) || !object(spec) || !object(status) || present(json::member(meta, "deletionTimestamp")) || present(json::member(meta, "namespace")) { return false; }
    let labels = json::member(meta, "labels"); let s3 = json::member(spec, "s3");
    if !metadata_map(labels) || !metadata_map(json::member(spec, "metadata")) || (present(s3) && !object(s3)) { return false; }
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion"); let registered = micros(text_of(meta, "creationTimestamp"));
    if !token(uid, 128) || !token(rv, 255) || registered <= 0 { return false; }
    let file = text_of(spec, "snapshotName"); let node = text_of(spec, "nodeName"); let location, has = json::as_string(json::member(spec, "location"));
    let bucket = text_of(s3, "bucket"); let prefix = text_of(s3, "prefix");
    if !has || file.len > 255 || node.len > 63 || location.len > 2048 || bucket.len > 63 || prefix.len > 1024 || present(s3) != (bucket.len > 0) { return false; }
    if text_of(labels, "etcd.k3s.cattle.io/snapshot-storage-node") != (if bucket.len > 0 { "s3" } else { node }) { return false; }
    let ready, valid = json::as_bool(json::member(status, "readyToUse")); let created = micros(text_of(status, "creationTime"));
    let failure = json::member(status, "error"); let message = text_of(failure, "message");
    if json::member(failure, "message") { let raw, ok = json::as_string(json::member(failure, "message")); if !ok { return false; } }
    if json::member(s3, "prefix") { let raw, ok = json::as_string(json::member(s3, "prefix")); if !ok { return false; } }
    let failed = if present(failure) { micros(text_of(failure, "time")) } else { 0 };
    if !valid || created <= 0 || created % 1000000 != 0 || message.len > 1024 || (present(failure) && (!object(failure) || failed <= 0 || ready)) { return false; }
    let quantity = json::member(status, "size");
    let size = if !ready && !present(quantity) { 0 } else { snapshot_bytes(quantity) };
    let f = SnapshotFile { file, node, location, bucket, prefix, ends_with(file, ".zip"), created / 1000000, size, ready, message };
    let name = snapshot_name(f);
    if name.len == 0 || snapshot_status(f).len == 0 || text_of(meta, "name") != name[..] { return false; }
    out = SnapshotRecord { uid, rv, name, registered / 1000000, failed / 1000000, f }; return true;
}

fn snapshot_identity(a: const SnapshotFile&, b: const SnapshotFile&) -> bool {
    return a.file[..] == b.file[..] && a.node[..] == b.node[..] && a.location[..] == b.location[..] && a.bucket[..] == b.bucket[..] && a.prefix[..] == b.prefix[..];
}
fn snapshot_matches(record: const SnapshotRecord&, f: const SnapshotFile&) -> bool {
    return snapshot_identity(record.file, f) && record.file.created == f.created && record.file.ready == f.ready && record.file.size == f.size && record.file.message[..] == f.message[..] && record.failed_at == (if f.message.len > 0 { f.created } else { 0 });
}
fn snapshot_get(c: const AddonClient&, f: const SnapshotFile&, out: SnapshotRecord&) -> i64 {
    let name = snapshot_name(f); if name.len == 0 { return -4; }
    var body = str(""); let code = addon_io(c, "GET", str(snapshot_base(), "/", name), "", body);
    if code != 200 { return code; }
    var response = SnapshotRecord { .. };
    if !snapshot_decode(body, response) || response.resource[..] != name[..] || !snapshot_identity(response.file, f) { return -4; }
    out = response; return 0;
}
// Compare all identity fields in addition to the short resource name digest.
fn snapshot_sync(c: const AddonClient&, f: const SnapshotFile&, out: SnapshotRecord&, extra: const u8[:] = "") -> i64 {
    let doc = snapshot_document(f, extra); if doc.len == 0 { return -4; }
    let path = str(snapshot_base(), "/", snapshot_name(f));
    for attempt in 3 {
        var actual = SnapshotRecord { .. };
        let rc = snapshot_get(c, f, actual);
        if rc != 404 && rc != 0 { return rc; }
        if rc == 0 && snapshot_matches(actual, f) { out = actual; return 0; }
        var payload = str(doc);
        if rc == 0 {
            payload = str("[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"", actual.uid, "\"},{\"op\":\"test\",\"path\":\"/metadata/resourceVersion\",\"value\":\"", actual.revision, "\"},{\"op\":\"add\",\"path\":\"/status\",\"value\":", snapshot_status(f), "}]");
        }
        var body = str("");
        let code = addon_io(c, if rc == 404 { "POST" } else { "PATCH" }, if rc == 404 { snapshot_base() } else { path[..] }, payload, body);
        if (code == 409 || (rc == 0 && (code == 422 || code == 404))) && attempt < 2 { continue; }
        if code != (if rc == 404 { 201 } else { 200 }) { return code; }
        var saved = SnapshotRecord { .. };
        if !snapshot_decode(body, saved) || !snapshot_matches(saved, f) || (rc == 0 && saved.uid[..] != actual.uid[..]) { return -4; }
        out = saved; return 0;
    }
    return 409;
}
// Missing means absence from a complete inventory, never a failed listing.
fn snapshot_expired(record: const SnapshotRecord&, now: i64, complete: bool, missing: bool, intentional: bool) -> bool {
    if !complete || !missing || record.registered <= 0 || now < record.registered || record.failed_at < 0 { return false; }
    if intentional { return true; }
    if record.failed_at > 0 { return now >= record.failed_at && now - record.failed_at >= 86400; }
    if !record.file.ready { return false; }
    if record.file.bucket.len > 0 { return now - record.registered >= 60; }
    return true;
}
fn snapshot_prune(c: const AddonClient&, record: const SnapshotRecord&, now: i64, complete: bool, missing: bool, intentional: bool) -> i64 {
    if !token(record.uid, 128) || !token(record.revision, 255) || record.resource.len == 0 || snapshot_name(record.file) != record.resource[..] { return -4; }
    if !snapshot_expired(record, now, complete, missing, intentional) { return 1; }
    let data = str("{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\",\"preconditions\":{\"uid\":\"", record.uid, "\",\"resourceVersion\":\"", record.revision, "\"}}");
    var body = str(""); let status = addon_io(c, "DELETE", str(snapshot_base(), "/", record.resource), data, body);
    if status == 200 || status == 202 || status == 404 { return 0; }
    return status;
}

// Publish only after the final page. A 410 requires a new traversal.
fn snapshot_list(c: const AddonClient&, limit: i64, out: SnapshotRecord[>..]&, node: const u8[:] = "") -> i64 {
    if node.len > 0 && (node.len > 63 || !node_name(node) || node[..] == "s3") { return -1; }
    return snapshot_list_filtered(c, limit, out, node, false);
}
fn snapshot_list_s3(c: const AddonClient&, limit: i64, out: SnapshotRecord[>..]&) -> i64 {
    return snapshot_list_filtered(c, limit, out, "", true);
}
fn snapshot_list_filtered(c: const AddonClient&, limit: i64, out: SnapshotRecord[>..]&, node: const u8[:], s3_only: bool) -> i64 {
    var selector = str("");
    if s3_only { selector = str("&labelSelector=etcd.k3s.cattle.io%2Fsnapshot-storage-node%3Ds3"); }
    else if node.len > 0 { selector = str("&labelSelector=etcd.k3s.cattle.io%2Fsnapshot-storage-node%3D", node); }
    if limit < 1 || limit > 256 { return -1; }
    var staged: SnapshotRecord[>..] = []; var cursor = str(""); var revision = str("");
    var seen:   u8[..64][..64]      = [];
    for page in 64 {
        let query = lb_page_query(limit, cursor); if query.len == 0 { return -4; }
        var body = str("");
        let code = addon_io(c, "GET", str(snapshot_base(), "?", query, selector), "", body);
        if code != 200 { return code; }
        if !metadata_text(body) { return -4; }
        var nodes: json::Node[>..] = []; var decoded = str("");
        let root, err = json::parse(body, nodes, decoded);
        if err.len > 0 || !object(root) || text_of(root, "apiVersion") != "k3s.cattle.io/v1" || text_of(root, "kind") != "ETCDSnapshotFileList" { return -4; }
        let meta = json::member(root, "metadata"); let rv = text_of(meta, "resourceVersion");
        if !object(meta) || !token(rv, 255) || (page > 0 && revision[..] != rv) { return -4; }
        if page == 0 { revision.append(rv); }
        let items = json::member(root, "items"); guard items else { return -4; }
        match items.val { Arr a => { if a.count > limit { return -4; } }, _ => { return -4; }, }
        var item = items.first;
        while item {
            if staged.len >= 4096 { return -2; }
            var record = SnapshotRecord { .. };
            if !snapshot_item(item, true, record) { return -4; }
            if s3_only && record.file.bucket.len == 0 { return -4; }
            if !s3_only && node.len > 0 && (record.file.node[..] != node || record.file.bucket.len != 0) { return -4; }
            for i in staged.len {
                if staged[i].uid[..] == record.uid[..] || staged[i].resource[..] == record.resource[..] { return -4; }
            }
            staged.push(record); item .= item.next;
        }
        let next, ok = json::as_string(json::member(meta, "continue"));
        if !ok && json::member(meta, "continue") { return -4; }
        if next.len == 0 {
            out.clear(); for i in staged.len { out.push(staged[i]); } return 0;
        }
        if lb_page_query(limit, next).len == 0 { return -4; }
        let digest = kube_digest_sha2::sha256_hex(next);
        for prior in seen { if prior[..] == digest[..] { return -4; } }
        let owned = str(next); seen.push(digest); cursor = copy(owned);
    }
    return -2;
}

// Local snapshot discovery. The caller supplies a dedicated, trusted directory.
struct DiskSnapshot { file: SnapshotFile = SnapshotFile { .. }, modified: i64 = 0, extra: u8[..8192] = "" }
struct DiskRound { files: i64 = 0, retained: i64 = 0, removed: i64 = 0, ignored: i64 = 0 }
fn snapshot_time(name: const u8[:], modified: i64) -> i64 {
    let end = if ends_with(name, ".zip") { name.len - 4 } else { name.len };
    var start = end;
    while start > 0 && name[start - 1] != '-' { start -= 1; }
    if start == end { return modified; }
    let raw = name[start..end];
    for ch in raw { if !ascii::is_digit(ch) { return modified; } }
    let seconds, ok = parse_int(raw);
    if !ok { return modified; }
    return seconds;
}
fn snapshot_directory(root: const u8[:]) -> bool {
    if root.len < 2 || root.len > 1780 || root[0] != '/' || ends_with(root, "/") { return false; }
    for part in split(root[1..], '/') { if !snapshot_segment(part) { return false; } }
    return true;
}
fn snapshot_extra(path: const u8[:], out: u8[>..]&) -> bool {
    var start = path.len;
    while start > 0 && path[start - 1] != '/' { start -= 1; }
    if start < 2 || start >= path.len { return false; }
    var parent = start - 1;
    while parent > 0 && path[parent - 1] != '/' { parent -= 1; }
    let dir = str(path[..parent], ".metadata");
    let dir_kind = stat_kind(dir, false);
    if dir_kind == 0 { return true; }
    if dir_kind != 2 { return false; }
    let sidecar = str(dir, "/", path[start..]);
    if stat_kind(sidecar, false) == 0 { return true; }
    var bytes = str("");
    if !stage_bytes(sidecar, 8192, bytes) || !metadata_text(bytes) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let doc, err = json::parse(bytes, nodes, decoded);
    if err.len > 0 || !object(doc) || !metadata_map(doc) { return false; }
    out.append(bytes); return true;
}
struct DiskFolder { path: u8[..1780], depth: i64 }
fn snapshot_walk(base: const u8[:], node: const u8[:], rows: DiskSnapshot[>..]&) -> i64 {
    if !snapshot_directory(base) || node.len > 63 || node[..] == "s3" || !node_name(node) { return -1; }
    var folders: DiskFolder[>..] = [];
    folders.push(DiskFolder { base, 0 });
    var index = 0;
    while index < folders.len {
        let folder = folders[index]; index += 1;
        let root = folder.path;
        if stat_kind(root, false) != 2 { return -8; }
        var entries = str(""); if !list_dir(root, entries) || entries.len > 1048576 { return -8; }
        var start = 0;
        for end in entries.len {
            if entries[end] != 10 { continue; }
            let name = entries[start..end]; start = end + 1;
            if !snapshot_segment(name) || name.len > 255 { return -4; }
            let path = str(root, "/", name); let kind = stat_kind(path, false);
            if kind == 2 {
                if name == ".metadata" { continue; }
                if folder.depth >= 16 || path.len > 1780 || folders.len >= 4096 { return -2; }
                folders.push(DiskFolder { path, folder.depth + 1 });
                continue;
            }
            if kind != 1 { return -8; }
            if ends_with(name, ".part") { continue; }
            if rows.len >= 1024 { return -2; }
            let bytes = stat_size(path, false); let modified = stat_mtime(path, false);
            if bytes <= 0 || modified < 0 { return -8; }
            let f = SnapshotFile { file: name, node: node, location: str("file://", path), compressed: ends_with(name, ".zip"), created: snapshot_time(name, modified), size: bytes, ready: true, .. };
            if snapshot_name(f).len == 0 { return -4; }
            var extra = str(""); if !snapshot_extra(path, extra) { return -8; }
            if stat_kind(path, false) != 1 || stat_size(path, false) != bytes || stat_mtime(path, false) != modified { return -8; }
            rows.push(DiskSnapshot { f, modified, extra });
        }
        if start != entries.len { return -8; }
    }
    return 0;
}
fn snapshot_scan(root: const u8[:], node: const u8[:], out: DiskSnapshot[>..]&) -> i64 {
    if !snapshot_directory(root) || node.len > 63 || node[..] == "s3" || !node_name(node) { return -1; }
    var rows: DiskSnapshot[>..] = [];
    let rc = snapshot_walk(root, node, rows); if rc != 0 { return rc; }
    out.clear(); for i in rows.len { out.push(rows[i]); }
    return 0;
}
fn snapshot_stable(a: const DiskSnapshot[:], b: const DiskSnapshot[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if !snapshot_identity(a[i].file, b[i].file) || a[i].modified != b[i].modified || a[i].file.size != b[i].file.size || a[i].extra[..] != b[i].extra[..] { return false; }
    }
    return true;
}
fn snapshot_scope(root: const u8[:], node: const u8[:], f: const SnapshotFile&) -> bool {
    if !snapshot_directory(root) || f.bucket.len != 0 || node != f.node[..] || snapshot_name(f).len == 0 { return false; }
    if f.location.len == 0 { return !f.ready; }
    if ends_with(f.file, ".part") || find(f.location, "/.metadata/") >= 0 { return false; }
    return starts_with(f.location, str("file://", root, "/"));
}
fn snapshot_missing(record: const SnapshotRecord&, files: const DiskSnapshot[:]) -> bool {
    for i in files.len {
        if snapshot_identity(record.file, files[i].file) { return false; }
    }
    return true;
}
fn snapshot_reconcile(c: const AddonClient&, root: const u8[:], node: const u8[:], now: i64, limit: i64, out: DiskRound&) -> i64 {
    if now < 1 || now > 253402300799 || limit < 1 || limit > 256 { return -1; }
    var before: DiskSnapshot[>..] = [];
    let scan = snapshot_scan(root, node, before); if scan != 0 { return scan; }
    var records: SnapshotRecord[>..] = [];
    let listed = snapshot_list(c, limit, records, node); if listed != 0 { return listed; }
    var report = DiskRound { files: before.len, .. };
    let published = snapshot_publish_disk(c, before); if published != 0 { return published; }
    var after: DiskSnapshot[>..] = [];
    let checked = snapshot_scan(root, node, after); if checked != 0 { return checked; }
    if !snapshot_stable(before, after) { return -8; }
    for i in records.len {
        let row = records[i];
        if !snapshot_scope(root, node, row.file) { report.ignored += 1; continue; }
        if !snapshot_missing(row, after) { report.retained += 1; continue; }
        if row.file.location.len > 0 {
            let path = row.file.location[7..];
            if stat_kind(root, false) != 2 || stat_kind(path, false) != 0 || stat_kind(str(path, ".part"), false) != 0 { return -8; }
        }
        let result = snapshot_prune(c, row, now, true, true, false);
        if result == 1 { report.retained += 1; }
        else if result == 0 { report.removed += 1; }
        else { return result; }
    }
    out = report; return 0;
}

fn snapshot_legacy_key(f: const SnapshotFile&) -> u8[>..] {
    var result = str(if f.bucket.len > 0 { "s3-" } else { "local-" });
    each_utf8(f.file) { cp =>
        if (cp >= 48 && cp <= 57) || (cp >= 65 && cp <= 90) || (cp >= 97 && cp <= 122) || cp == 45 || cp == 46 { result.push(cp as u8); }
        else { result.push('_'); }
    }
    return result;
}
// A sanitized key is not unique. Require the original identity before importing.
fn snapshot_legacy_entry(f: const SnapshotFile&, raw: const u8[:], out: u8[>..]&) -> bool {
    if raw.len > 65536 || !metadata_text(raw) || f.bucket.len != 0 { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let entry, err = json::parse(raw, nodes, decoded);
    if err.len > 0 || !object(entry) || text_of(entry, "name") != f.file[..] || text_of(entry, "nodeName") != f.node[..] || text_of(entry, "location") != f.location[..] || present(json::member(entry, "s3Config")) { return false; }
    let field = text_of(entry, "metadata"); if field.len == 0 || field.len > 10924 { return false; } let encoded = str(field);
    var bytes = str("");
    if !base64::decode(bytes, encoded) || bytes.len > 8192 || !metadata_text(bytes) { return false; }
    var canonical = str(""); base64::encode(canonical, bytes);
    if canonical[..] != encoded[..] { return false; }
    var tree: json::Node[>..] = []; var strings = str("");
    let doc, error = json::parse(bytes, tree, strings);
    if error.len > 0 || !object(doc) || !metadata_map(doc) { return false; }
    out.append(bytes); return true;
}
fn snapshot_publish_disk(c: const AddonClient&, files: const DiskSnapshot[:]) -> i64 {
    var need = false;
    for i in files.len { if files[i].extra.len == 0 { need = true; break; } }
    var config = str("{}");
    if need {
        var reply = str("");
        let code = addon_io(c, "GET", "/api/v1/namespaces/kube-system/configmaps/k3s-etcd-snapshots", "", reply);
        if code == 200 { config = copy(reply); }
        else if code != 404 { return code; }
    }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(config, nodes, decoded);
    if err.len > 0 || !object(root) { return -4; }
    let data = json::member(root, "data");
    if data {
        let meta = json::member(root, "metadata");
        if !object(meta) || text_of(root, "kind") != "ConfigMap" || text_of(root, "apiVersion") != "v1" || text_of(meta, "namespace") != "kube-system" || text_of(meta, "name") != "k3s-etcd-snapshots" || !metadata_map(data) { return -4; }
    }
    for i in files.len {
        var extra = str(files[i].extra);
        if extra.len == 0 && data {
            let raw = text_of(data, snapshot_legacy_key(files[i].file));
            if raw.len > 0 { let matched = snapshot_legacy_entry(files[i].file, raw, extra); }
        }
        var saved = SnapshotRecord { .. };
        let rc = snapshot_sync(c, files[i].file, saved, extra); if rc != 0 { return rc; }
    }
    return 0;
}

// K3s S3 snapshot config Secret parsing and S3 ETCDSnapshotFile reconciliation.
struct SnapshotS3Config {
    endpoint:      u8[..253]   = "s3.amazonaws.com",
    region:        u8[..63]    = "us-east-1",
    bucket:        u8[..63]    = "",
    folder:        u8[..1024]  = "",
    bucket_lookup: u8[..15]    = "",
    access_key:    u8[..128]   = "",
    secret_key:    u8[..128]   = "",
    session_token: u8[..1024]  = "",
    proxy:         u8[..255]   = "",
    timeout_s:     i64         = 300,
    retention:     i64         = 5,
    insecure:      bool        = false,
    skip_ssl:      bool        = false,
    ca_name:       u8[..253]   = "",
    ca_bundle:     u8[..16384] = "",
}
fn snapshot_duration_s(raw: const u8[:]) -> i64 {
    if raw.len < 2 || raw.len > 32 { return -1; }
    var pos = 0; var total: i64 = 0; var saw = false;
    while pos < raw.len {
        var n: i64 = 0; var digits = 0;
        while pos < raw.len && ascii::is_digit(raw[pos]) {
            let d: i64 = raw[pos] - 48;
            if n > (86400 - d) / 10 { return -1; }
            n = n * 10 + d; pos += 1; digits += 1;
        }
        if digits == 0 || pos >= raw.len { return -1; }
        let unit = raw[pos]; pos += 1;
        let mult = if unit == 's' { 1 } else if unit == 'm' { 60 } else if unit == 'h' { 3600 } else { 0 };
        if mult == 0 || n > (86400 - total) / mult { return -1; }
        total += n * mult; saw = true;
    }
    return if saw && total > 0 { total } else { -1 };
}
fn snapshot_b64_field(data: json::Node?, key: const u8[:], max_len: i64, present_out: bool&, out: u8[>..]&) -> bool {
    let field = json::member(data, key);
    guard field else { present_out = false; return true; }
    let encoded, ok = json::as_string(field);
    if !ok || encoded.len > ((max_len + 2) / 3) * 4 { return false; }
    var bytes = str("");
    if encoded.len > 0 {
        if !base64::decode(bytes, encoded) || bytes.len > max_len { return false; }
        var canonical = str(""); base64::encode(canonical, bytes);
        if canonical[..] != encoded[..] { return false; }
    }
    present_out = true; out.append(bytes); return true;
}
fn snapshot_ascii_token(s: const u8[:], max_len: i64) -> bool {
    if s.len == 0 || s.len > max_len { return false; }
    for c in s { if c <= 32 || c >= 127 { return false; } }
    return true;
}
fn snapshot_parse_bool_flag(s: const u8[:], out: bool&) -> bool {
    if s == "true" || s == "1" { out = true; return true; }
    if s == "false" || s == "0" { out = false; return true; }
    return false;
}
fn snapshot_s3_parse_secret(name: const u8[:], raw: const u8[:], out: SnapshotS3Config&) -> bool {
    if !node_name(name) || raw.len == 0 || raw.len > 131072 || !metadata_text(raw) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(raw, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "apiVersion") != "v1" || text_of(root, "kind") != "Secret" { return false; }
    let meta = json::member(root, "metadata"); let data = json::member(root, "data");
    if !object(meta) || text_of(meta, "namespace") != "kube-system" || text_of(meta, "name") != name || !object(data) || !metadata_map(data) { return false; }
    var cfg = SnapshotS3Config { .. };
    var has = false; var v = str("");
    if !snapshot_b64_field(data, "etcd-s3-bucket", 63, has, v) || !has || !node_name(v) { return false; }
    cfg.bucket = v;

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-endpoint", 253, has, v) { return false; }
    if has { if !snapshot_ascii_token(v, 253) { return false; } cfg.endpoint = v; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-region", 63, has, v) { return false; }
    if has { if !snapshot_ascii_token(v, 63) { return false; } cfg.region = v; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-folder", 1024, has, v) { return false; }
    if has && v.len > 0 {
        var s = 0; var e = v.len;
        while s < e && v[s] == '/' { s += 1; }
        while e > s && v[e - 1] == '/' { e -= 1; }
        let clean = v[s..e];
        if clean.len > 0 {
            for part in split(clean, '/') { if !snapshot_segment(part) { return false; } }
            cfg.folder = clean;
        }
    }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-bucket-lookup-type", 15, has, v) { return false; }
    if has && v.len > 0 {
        var low = str(""); for c in v { low.push(if c >= 65 && c <= 90 { c + 32 } else { c }); }
        if low[..] != "auto" && low[..] != "path" && low[..] != "dns" { return false; }
        cfg.bucket_lookup = low;
    }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-access-key", 128, has, v) { return false; }
    if has && v.len > 0 { if !snapshot_ascii_token(v, 128) { return false; } cfg.access_key = v; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-secret-key", 128, has, v) { return false; }
    if has && v.len > 0 {
        for c in v { if c < 32 || c >= 127 { return false; } }
        cfg.secret_key = v;
    }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-session-token", 1024, has, v) { return false; }
    if has && v.len > 0 { if !snapshot_ascii_token(v, 1024) { return false; } cfg.session_token = v; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-proxy", 255, has, v) { return false; }
    if has && v.len > 0 {
        if !snapshot_ascii_token(v, 255) || (v[..] != "none" && find(v, "://") <= 0) { return false; }
        cfg.proxy = v;
    }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-timeout", 32, has, v) { return false; }
    if has { let secs = snapshot_duration_s(v); if secs <= 0 { return false; } cfg.timeout_s = secs; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-retention", 16, has, v) { return false; }
    if has {
        let ret, ok = parse_int(v); if !ok || ret < 0 || ret > 4096 { return false; }
        cfg.retention = ret;
    }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-insecure", 16, has, v) { return false; }
    if has && !snapshot_parse_bool_flag(v, cfg.insecure) { return false; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-skip-ssl-verify", 16, has, v) { return false; }
    if has && !snapshot_parse_bool_flag(v, cfg.skip_ssl) { return false; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-endpoint-ca", 16384, has, v) { return false; }
    if has { cfg.ca_bundle = v; }

    v.clear(); if !snapshot_b64_field(data, "etcd-s3-endpoint-ca-name", 253, has, v) { return false; }
    if has && v.len > 0 { if !node_name(v) { return false; } cfg.ca_name = v; }

    out = cfg; return true;
}
fn snapshot_s3_append_ca_cm(name: const u8[:], raw: const u8[:], cfg: SnapshotS3Config&) -> bool {
    if !node_name(name) || raw.len == 0 || raw.len > 131072 || !metadata_text(raw) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(raw, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "apiVersion") != "v1" || text_of(root, "kind") != "ConfigMap" { return false; }
    let meta = json::member(root, "metadata");
    if !object(meta) || text_of(meta, "namespace") != "kube-system" || text_of(meta, "name") != name { return false; }
    let data = json::member(root, "data"); let bin = json::member(root, "binaryData");
    if !metadata_map(data) || !metadata_map(bin) { return false; }
    var merged = str(cfg.ca_bundle);
    var added = false;
    if data {
        var p = data.first;
        while p {
            let s, ok = json::as_string(p);
            if !ok { return false; }
            if s.len > 0 {
                if merged.len + s.len > 16384 { return false; }
                merged.append(s); added = true;
            }
            p .= p.next;
        }
    }
    if bin {
        var p = bin.first;
        while p {
            let enc, ok = json::as_string(p);
            if !ok || enc.len > 21848 { return false; }
            if enc.len > 0 {
                var bytes = str("");
                if !base64::decode(bytes, enc) { return false; }
                var canon = str(""); base64::encode(canon, bytes);
                if canon[..] != enc || merged.len + bytes.len > 16384 { return false; }
                merged.append(bytes); added = true;
            }
            p .= p.next;
        }
    }
    if !added { return false; }
    cfg.ca_bundle = merged; return true;
}
fn snapshot_s3_load_secret(c: const AddonClient&, secret_name: const u8[:], out: SnapshotS3Config&) -> i64 {
    if !node_name(secret_name) { return -1; }
    var body = str("");
    let code = addon_io(c, "GET", str("/api/v1/namespaces/kube-system/secrets/", secret_name), "", body);
    if code != 200 { return code; }
    var cfg = SnapshotS3Config { .. };
    if !snapshot_s3_parse_secret(secret_name, body, cfg) { return -4; }
    if cfg.ca_name.len > 0 {
        var cm = str("");
        let cm_code = addon_io(c, "GET", str("/api/v1/namespaces/kube-system/configmaps/", cfg.ca_name), "", cm);
        if cm_code != 200 { return cm_code; }
        if !snapshot_s3_append_ca_cm(cfg.ca_name, cm, cfg) { return -4; }
    }
    out = cfg; return 0;
}
fn snapshot_s3_scope(bucket: const u8[:], prefix: const u8[:], f: const SnapshotFile&) -> bool {
    if !node_name(bucket) || prefix.len > 1024 || starts_with(prefix, "/") || ends_with(prefix, "/") { return false; }
    if prefix.len > 0 { for part in split(prefix, '/') { if !snapshot_segment(part) { return false; } } }
    if f.bucket.len == 0 || snapshot_name(f).len == 0 { return false; }
    return f.bucket[..] == bucket && f.prefix[..] == prefix;
}
fn snapshot_s3_reconcile(
    c:      const AddonClient&,
    bucket: const u8[:],
    prefix: const u8[:],
    before: const DiskSnapshot[:],
    after:  const DiskSnapshot[:],
    now:    i64,
    limit:  i64,
    out:    DiskRound&,
) -> i64 {
    if now < 1 || now > 253402300799 || limit < 1 || limit > 256 || !node_name(bucket) || before.len > 1024 || after.len > 1024 { return -1; }
    for i in before.len { if !before[i].file.ready || !snapshot_s3_scope(bucket, prefix, before[i].file) { return -1; } }
    for i in after.len { if !after[i].file.ready || !snapshot_s3_scope(bucket, prefix, after[i].file) { return -1; } }
    var records: SnapshotRecord[>..] = [];
    let listed = snapshot_list_s3(c, limit, records); if listed != 0 { return listed; }
    var report = DiskRound { files: before.len, .. };
    for i in before.len {
        var saved = SnapshotRecord { .. };
        let rc = snapshot_sync(c, before[i].file, saved, before[i].extra); if rc != 0 { return rc; }
    }
    if !snapshot_stable(before, after) { return -8; }
    for i in records.len {
        let row = records[i];
        if !snapshot_s3_scope(bucket, prefix, row.file) { report.ignored += 1; continue; }
        if !snapshot_missing(row, after) { report.retained += 1; continue; }
        let result = snapshot_prune(c, row, now, true, true, false);
        if result == 1 { report.retained += 1; }
        else if result == 0 { report.removed += 1; }
        else { return result; }
    }
    out = report; return 0;
}

// --- Kubernetes cluster-bootstrap token Secrets and Bearer SelfSubjectReview ---

struct BootstrapToken {
    id:          u8[..6]   = "",
    secret:      u8[..16]  = "",
    description: u8[..255] = "",
    expires:     i64       = 0,
    auth_usage:  bool      = false,
    sign_usage:  bool      = false,
    groups:      u8[..512] = "",
    uid:         u8[..128] = "",
    revision:    u8[..255] = "",
}
fn bootstrap_alnum(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}
fn bootstrap_id_ok(id: const u8[:]) -> bool {
    if id.len != 6 { return false; }
    for c in id { if !bootstrap_alnum(c) { return false; } }
    return true;
}
fn bootstrap_secret_ok(sec: const u8[:]) -> bool {
    if sec.len != 16 { return false; }
    for c in sec { if !bootstrap_alnum(c) { return false; } }
    return true;
}
fn bootstrap_group_ok(group: const u8[:]) -> bool {
    if group.len <= 21 || group.len > 128 || !starts_with(group, "system:bootstrappers:") { return false; }
    let tail = group[21..];
    if tail[0] == ':' || tail[tail.len - 1] == ':' || tail[0] == '-' || tail[tail.len - 1] == '-' { return false; }
    var prev_colon = false;
    for c in tail {
        if !(bootstrap_alnum(c) || c == '-' || c == '.' || c == ':' || c == '_') || (c == ':' && prev_colon) { return false; }
        prev_colon = c == ':';
    }
    return true;
}
fn bootstrap_groups_ok(csv: const u8[:]) -> bool {
    if csv.len == 0 { return true; }
    if csv.len > 512 { return false; }
    var seen: u8[..128][16] = [""; 16];
    var count = 0;
    for part in split(csv, ',') {
        if count >= 16 || !bootstrap_group_ok(part) { return false; }
        for i in count { if seen[i][..] == part { return false; } }
        seen[count] = part; count += 1;
    }
    return count > 0;
}
fn bootstrap_b64_append(out: u8[>..]&, key: const u8[:], raw: const u8[:], first: bool) {
    if !first { out.push(','); }
    var enc = str(""); base64::encode(enc, raw);
    out.append(str("\"", key, "\":\"", enc, "\""));
}
fn bootstrap_secret_doc(bt: const BootstrapToken&, now: i64, ttl_s: i64) -> u8[>..] {
    if !bootstrap_id_ok(bt.id) || !bootstrap_secret_ok(bt.secret) || !metadata_text(bt.description) || !bootstrap_groups_ok(bt.groups) { return str(""); }
    if bt.expires < 0 || ttl_s < 0 || bt.expires > 253402300799 { return str(""); }
    var exp = bt.expires;
    if exp == 0 && ttl_s > 0 {
        if now <= 0 || ttl_s > 253402300799 - now { return str(""); }
        exp = now + ttl_s;
    }
    var doc = str("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"namespace\":\"kube-system\",\"name\":\"bootstrap-token-", bt.id, "\"},\"type\":\"bootstrap.kubernetes.io/token\",\"data\":{");
    bootstrap_b64_append(doc, "token-id", bt.id, true);
    bootstrap_b64_append(doc, "token-secret", bt.secret, false);
    if bt.description.len > 0 { bootstrap_b64_append(doc, "description", bt.description, false); }
    if exp > 0 { bootstrap_b64_append(doc, "expiration", timestamp(exp * 1000000, false), false); }
    if bt.auth_usage { bootstrap_b64_append(doc, "usage-bootstrap-authentication", "true", false); }
    if bt.sign_usage { bootstrap_b64_append(doc, "usage-bootstrap-signing", "true", false); }
    if bt.groups.len > 0 { bootstrap_b64_append(doc, "auth-extra-groups", bt.groups, false); }
    doc.append("}}");
    return doc;
}
fn bootstrap_secret_item(root: json::Node?, listed: bool, out: BootstrapToken&) -> bool {
    if !object(root) { return false; }
    if (!listed || json::member(root, "apiVersion")) && text_of(root, "apiVersion") != "v1" { return false; }
    if (!listed || json::member(root, "kind")) && text_of(root, "kind") != "Secret" { return false; }
    if text_of(root, "type") != "bootstrap.kubernetes.io/token" { return false; }
    let meta = json::member(root, "metadata"); let data = json::member(root, "data");
    if !object(meta) || !object(data) || !metadata_map(data) || present(json::member(meta, "deletionTimestamp")) { return false; }
    if text_of(meta, "namespace") != "kube-system" { return false; }
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    if !token(uid, 128) || !token(rv, 255) { return false; }
    var has = false; var id = str(""); var sec = str("");
    if !snapshot_b64_field(data, "token-id", 6, has, id) || !has || !bootstrap_id_ok(id) { return false; }
    if text_of(meta, "name") != str("bootstrap-token-", id)[..] { return false; }
    if !snapshot_b64_field(data, "token-secret", 16, has, sec) || !has || !bootstrap_secret_ok(sec) { return false; }
    var desc = str("");
    if !snapshot_b64_field(data, "description", 255, has, desc) || (has && !metadata_text(desc)) { return false; }
    var exp_str = str(""); var exp: i64 = 0;
    if !snapshot_b64_field(data, "expiration", 64, has, exp_str) { return false; }
    if has && exp_str.len > 0 {
        let us = micros(exp_str);
        if us <= 0 || us % 1000000 != 0 { return false; }
        exp = us / 1000000;
    }
    var auth_s = str(""); var sign_s = str("");
    if !snapshot_b64_field(data, "usage-bootstrap-authentication", 16, has, auth_s) { return false; }
    let auth_u = has && auth_s[..] == "true";
    if !snapshot_b64_field(data, "usage-bootstrap-signing", 16, has, sign_s) { return false; }
    let sign_u = has && sign_s[..] == "true";
    var grps = str("");
    if !snapshot_b64_field(data, "auth-extra-groups", 512, has, grps) { return false; }
    if has && grps.len > 0 && !bootstrap_groups_ok(grps) { return false; }
    out = BootstrapToken { id: id, secret: sec, description: desc, expires: exp, auth_usage: auth_u, sign_usage: sign_u, groups: grps, uid: uid, revision: rv };
    return true;
}
fn bootstrap_secret_decode(raw: const u8[:], out: BootstrapToken&) -> bool {
    if raw.len == 0 || raw.len > 131072 || !metadata_text(raw) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(raw, nodes, decoded);
    return err.len == 0 && bootstrap_secret_item(root, false, out);
}
fn bootstrap_token_create(c: const AddonClient&, bt: const BootstrapToken&, now: i64, ttl_s: i64, out: BootstrapToken&) -> i64 {
    let doc = bootstrap_secret_doc(bt, now, ttl_s);
    if doc.len == 0 { return -4; }
    var body = str("");
    let code = addon_io(c, "POST", "/api/v1/namespaces/kube-system/secrets", doc, body);
    if code != 201 { return code; }
    var saved = BootstrapToken { .. };
    if !bootstrap_secret_decode(body, saved) || saved.id[..] != bt.id[..] || saved.secret[..] != bt.secret[..] { return -4; }
    out = saved; return 0;
}
fn bootstrap_token_get(c: const AddonClient&, id: const u8[:], out: BootstrapToken&) -> i64 {
    if !bootstrap_id_ok(id) { return -1; }
    var body = str("");
    let code = addon_io(c, "GET", str("/api/v1/namespaces/kube-system/secrets/bootstrap-token-", id), "", body);
    if code != 200 { return code; }
    var saved = BootstrapToken { .. };
    if !bootstrap_secret_decode(body, saved) || saved.id[..] != id { return -4; }
    out = saved; return 0;
}
fn bootstrap_token_list(c: const AddonClient&, limit: i64, out: BootstrapToken[>..]&) -> i64 {
    if limit < 1 || limit > 256 { return -1; }
    var staged: BootstrapToken[>..] = []; var cursor = str(""); var revision = str("");
    var seen:   u8[..64][..64]      = [];
    for page in 64 {
        let query = lb_page_query(limit, cursor); if query.len == 0 { return -4; }
        var body = str("");
        let code = addon_io(c, "GET", str("/api/v1/namespaces/kube-system/secrets?", query, "&fieldSelector=type%3Dbootstrap.kubernetes.io%2Ftoken"), "", body);
        if code != 200 { return code; }
        if !metadata_text(body) { return -4; }
        var nodes: json::Node[>..] = []; var decoded = str("");
        let root, err = json::parse(body, nodes, decoded);
        if err.len > 0 || !object(root) || text_of(root, "apiVersion") != "v1" || text_of(root, "kind") != "SecretList" { return -4; }
        let meta = json::member(root, "metadata"); let rv = text_of(meta, "resourceVersion");
        if !object(meta) || !token(rv, 255) || (page > 0 && revision[..] != rv) { return -4; }
        if page == 0 { revision.append(rv); }
        let items = json::member(root, "items"); guard items else { return -4; }
        match items.val { Arr a => { if a.count > limit { return -4; } }, _ => { return -4; }, }
        var item = items.first;
        while item {
            if staged.len >= 4096 { return -2; }
            var bt = BootstrapToken { .. };
            if !bootstrap_secret_item(item, true, bt) { return -4; }
            for i in staged.len { if staged[i].uid[..] == bt.uid[..] || staged[i].id[..] == bt.id[..] { return -4; } }
            staged.push(bt); item .= item.next;
        }
        let next, ok = json::as_string(json::member(meta, "continue"));
        if !ok && json::member(meta, "continue") { return -4; }
        if next.len == 0 {
            out.clear(); for i in staged.len { out.push(staged[i]); } return 0;
        }
        if lb_page_query(limit, next).len == 0 { return -4; }
        let digest = kube_digest_sha2::sha256_hex(next);
        for prior in seen { if prior[..] == digest[..] { return -4; } }
        let owned = str(next); seen.push(digest); cursor = copy(owned);
    }
    return -2;
}
fn bootstrap_token_delete(c: const AddonClient&, bt: const BootstrapToken&) -> i64 {
    if !bootstrap_id_ok(bt.id) || !token(bt.uid, 128) || !token(bt.revision, 255) { return -4; }
    let data = str("{\"apiVersion\":\"v1\",\"kind\":\"DeleteOptions\",\"preconditions\":{\"uid\":\"", bt.uid, "\",\"resourceVersion\":\"", bt.revision, "\"}}");
    var body = str("");
    let status = addon_io(c, "DELETE", str("/api/v1/namespaces/kube-system/secrets/bootstrap-token-", bt.id), data, body);
    if status == 200 || status == 202 || status == 404 { return 0; }
    return status;
}
fn bootstrap_token_review(
    host:         const u8[:],
    port:         i32,
    server:       const u8[:],
    ms:           i32,
    trust:        const u8[:],
    utc:          i64,
    bearer_token: const u8[:],
    user_out:     u8[>..]&,
    groups_out:   u8[>..]&,
) -> i64 {
    if port < 1 || port > 65535 || ms <= 0 || ms > 60000 || !snapshot_ascii_token(host, 253) || !snapshot_ascii_token(server, 253) { return -1; }
    if bearer_token.len != 23 || bearer_token[6] != '.' || !bootstrap_id_ok(bearer_token[..6]) || !bootstrap_secret_ok(bearer_token[7..]) { return -1; }
    let sock = net::connect_tcp(host, port, ms);
    if sock <= 0 { return -3; }
    defer net::close(sock);
    if !net::set_timeout(sock, ms, ms) { return -1; }
    var channel = kube_crypto_tls::Channel { .. };
    defer kube_crypto_tls::reset(channel);
    if !kube_crypto_tls::handshake(sock, server, trust, utc, channel) { return -7; }
    let payload = "{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"SelfSubjectReview\"}";
    let req = str("POST /apis/authentication.k8s.io/v1/selfsubjectreviews HTTP/1.1\r\nHost: ", server, "\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer ", bearer_token, "\r\nContent-Length: ", payload.len, "\r\n\r\n", payload);
    if !kube_crypto_tls::send(sock, channel, req) { return -1; }
    var body = str("");
    let status = kube_http_client::read_response(sock, true, channel, ms, 65536, body);
    if status != 200 && status != 201 { return status; }
    if !metadata_text(body) { return -4; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(body, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "kind") != "SelfSubjectReview" { return -4; }
    let st = json::member(root, "status"); let ui = json::member(st, "userInfo");
    if !object(st) || !object(ui) { return -4; }
    let uname = text_of(ui, "username");
    if uname.len == 0 || uname.len > 255 { return -4; }
    let gnode = json::member(ui, "groups");
    var grps = str("");
    if gnode {
        match gnode.val { Arr => {}, _ => { return -4; }, }
        var p = gnode.first; var first = true;
        while p {
            let s, ok = json::as_string(p);
            if !ok || s.len == 0 { return -4; }
            if !first { grps.push(','); }
            grps.append(s); first = false; p .= p.next;
        }
    }
    let owned_user = str(uname);
    user_out.clear(); user_out.append(owned_user);
    groups_out.clear(); groups_out.append(grps);
    return 0;
}

// Dynamiclistener kubernetes.io/tls Secret persistence, SAN merge/prune, and static protection.
struct DynCertSecret {
    ns:          u8[..63]   = "kube-system",
    name:        u8[..253]  = "k3s-serving",
    uid:         u8[..128]  = "",
    revision:    u8[..255]  = "",
    fingerprint: u8[..64]   = "",
    is_static:   bool       = false,
    sans:        u8[..4096] = "",
}
fn dyn_san_valid(cn: const u8[:]) -> bool {
    if cn.len == 0 || cn.len > 253 { return false; }
    var ip_out: u8[16] = [0; 16];
    if kube_net_ip::parse(cn, ip_out) > 0 { return true; }
    let s = if starts_with(cn, "*.") { cn[2..] } else { cn };
    if starts_with(cn, "*.") {
        var dot = false;
        for c in s { if c == '.' { dot = true; } }
        if !dot { return false; }
    }
    return node_name(s);
}
fn dyn_cn_key(cn: const u8[:], out: u8[>..]&) -> bool {
    if out.len != 0 || !dyn_san_valid(cn) { return false; }
    let raw = str("listener.cattle.io/cn-", cn);
    var needs_hash = raw.len >= 64;
    for c in raw { if c == ':' || c == '*' { needs_hash = true; } }
    if !needs_hash { out.append(raw); return true; }
    let digest = kube_digest_sha2::sha256_hex(raw);
    let lim = if raw.len > 56 { 56 } else { raw.len };
    for i in lim {
        let c = raw[i];
        out.push(if c == ':' || c == '*' { '_' } else { c });
    }
    out.push('-');
    out.append(digest[..6]);
    return true;
}
fn dyn_san_covered(cn: const u8[:], existing_nl: const u8[:]) -> bool {
    if !dyn_san_valid(cn) || starts_with(cn, "*.") { return false; }
    var ip_out: u8[16] = [0; 16];
    if kube_net_ip::parse(cn, ip_out) > 0 { return false; }
    var dot = -1;
    for i in cn.len { if cn[i] == '.' { dot = i; break; } }
    if dot < 1 { return false; }
    let parent = str("*", cn[dot..]);
    for line in split(existing_nl, '\n') { if line == parent[..] { return true; } }
    return false;
}
fn dyn_list_has(nl: const u8[:], item: const u8[:]) -> bool {
    for line in split(nl, '\n') { if line == item { return true; } }
    return false;
}
fn dyn_merge_sans(
    existing_nl:    const u8[:], requested_nl: const u8[:], allow_nl: const u8[:],
    allow_wildcard: bool, prune_stale: bool, max_sans: i64,
    out_nl:         u8[>..]&, changed: bool&,
) -> bool {
    if max_sans < 0 || out_nl.len != 0 { return false; }
    var merged = str("");
    var count = 0;
    var diff = false;
    for ex in split(existing_nl, '\n') {
        if ex.len == 0 || !dyn_san_valid(ex) { continue; }
        if prune_stale && allow_nl.len > 0 && !dyn_list_has(allow_nl, ex) {
            diff = true;
            continue;
        }
        if dyn_list_has(merged, ex) { continue; }
        if merged.len > 0 { merged.push('\n'); }
        merged.append(ex); count += 1;
    }
    for req in split(requested_nl, '\n') {
        if req.len == 0 || !dyn_san_valid(req) { continue; }
        if starts_with(req, "*.") && !allow_wildcard { continue; }
        if prune_stale && allow_nl.len > 0 && !dyn_list_has(allow_nl, req) { continue; }
        if dyn_list_has(merged, req) || dyn_san_covered(req, merged) { continue; }
        if max_sans > 0 && count >= max_sans { break; }
        if merged.len > 0 { merged.push('\n'); }
        merged.append(req); count += 1; diff = true;
    }
    if merged.len > 4096 { return false; }
    out_nl.append(merged);
    changed = diff;
    return true;
}
// Returns: 0=NOOP, 1=CREATE, 2=UPDATE, 3=STATIC_SKIP, -1=invalid.
fn dyn_plan_action(
    exists:   bool, current: const DynCertSecret&, requested_nl: const u8[:],
    allow_nl: const u8[:], allow_wildcard: bool, prune_stale: bool,
    max_sans: i64, expiring: bool, merged_sans_out: u8[>..]&,
) -> i64 {
    if max_sans < 0 || merged_sans_out.len != 0 { return -1; }
    if exists && current.is_static { return 3; }
    var merged = str("");
    var changed = false;
    let base = if exists { current.sans[..] } else { "" };
    if !dyn_merge_sans(base, requested_nl, allow_nl, allow_wildcard, prune_stale, max_sans, merged, changed) { return -1; }
    if merged.len == 0 { return -1; }
    merged_sans_out.append(merged);
    if !exists { return 1; }
    if expiring || changed { return 2; }
    return 0;
}
fn dyn_fingerprint_ok(fp: const u8[:]) -> bool {
    if fp.len == 0 { return true; }
    if fp.len != 45 || !starts_with(fp, "SHA1=") { return false; }
    for c in fp[5..] { if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) { return false; } }
    return true;
}
fn dyn_secret_doc(meta: const DynCertSecret&, crt_pem: const u8[:], key_pem: const u8[:]) -> u8[>..] {
    if !segment(meta.ns) || !node_name(meta.name) || crt_pem.len == 0 || key_pem.len == 0 || crt_pem.len > 32768 || key_pem.len > 16384 { return str(""); }
    if !dyn_fingerprint_ok(meta.fingerprint) { return str(""); }
    if meta.revision.len > 0 && !token(meta.revision, 255) { return str(""); }
    var doc = str("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"kubernetes.io/tls\",\"metadata\":{\"namespace\":\"", meta.ns, "\",\"name\":\"", meta.name, "\"");
    if meta.revision.len > 0 { doc.append(str(",\"resourceVersion\":\"", meta.revision, "\"")); }
    doc.append(",\"annotations\":{");
    var first = true;
    if meta.fingerprint.len > 0 {
        doc.append(str("\"listener.cattle.io/fingerprint\":\"", meta.fingerprint, "\""));
        first = false;
    }
    if meta.is_static {
        if !first { doc.push(','); }
        doc.append("\"listener.cattle.io/static\":\"true\"");
        first = false;
    }
    var seen = str("\n");
    for cn in split(meta.sans, '\n') {
        if cn.len == 0 { continue; }
        if !dyn_san_valid(cn) { return str(""); }
        let needle = str("\n", cn, "\n");
        if find(seen, needle) >= 0 { continue; }
        seen.append(cn); seen.push('\n');
        var akey = str("");
        if !dyn_cn_key(cn, akey) { return str(""); }
        if !first { doc.push(','); }
        doc.append(str("\"", akey, "\":\"", cn, "\""));
        first = false;
    }
    doc.append("}},\"data\":{");
    bootstrap_b64_append(doc, "tls.crt", crt_pem, true);
    bootstrap_b64_append(doc, "tls.key", key_pem, false);
    doc.append("}}");
    return doc;
}
fn dyn_secret_decode(raw: const u8[:], meta_out: DynCertSecret&, crt_out: u8[>..]&, key_out: u8[>..]&) -> bool {
    if raw.len == 0 || raw.len > 131072 || !metadata_text(raw) { return false; }
    var nodes: json::Node[>..] = []; var decoded = str("");
    let root, err = json::parse(raw, nodes, decoded);
    if err.len > 0 || !object(root) || text_of(root, "apiVersion") != "v1" || text_of(root, "kind") != "Secret" { return false; }
    if text_of(root, "type") != "kubernetes.io/tls" { return false; }
    let meta = json::member(root, "metadata"); let data = json::member(root, "data");
    if !object(meta) || !object(data) || !metadata_map(data) || present(json::member(meta, "deletionTimestamp")) { return false; }
    let ns = text_of(meta, "namespace"); let name = text_of(meta, "name");
    let uid = text_of(meta, "uid"); let rv = text_of(meta, "resourceVersion");
    if !segment(ns) || !node_name(name) || !token(uid, 128) || !token(rv, 255) { return false; }
    let anns = json::member(meta, "annotations");
    if present(anns) && !metadata_map(anns) { return false; }
    let fp = text_of(anns, "listener.cattle.io/fingerprint");
    if !dyn_fingerprint_ok(fp) { return false; }
    let is_static = text_of(anns, "listener.cattle.io/static") == "true";
    var sans = str("");
    if anns {
        var p = anns.first;
        while p {
            if starts_with(p.key, "listener.cattle.io/cn-") {
                let val, ok = json::as_string(p);
                if !ok || !dyn_san_valid(val) { return false; }
                if !dyn_list_has(sans, val) {
                    if sans.len > 0 { sans.push('\n'); }
                    if sans.len + val.len > 4096 { return false; }
                    sans.append(val);
                }
            }
            p .= p.next;
        }
    }
    var has_crt = false; var has_key = false;
    var crt = str(""); var key = str("");
    if !snapshot_b64_field(data, "tls.crt", 32768, has_crt, crt) || !has_crt || crt.len == 0 { return false; }
    if !snapshot_b64_field(data, "tls.key", 16384, has_key, key) || !has_key || key.len == 0 { return false; }
    meta_out = DynCertSecret { ns: ns, name: name, uid: uid, revision: rv, fingerprint: fp, is_static: is_static, sans: sans };
    crt_out.clear(); crt_out.append(crt);
    key_out.clear(); key_out.append(key);
    return true;
}
fn dyn_secret_get(c: const AddonClient&, ns: const u8[:], name: const u8[:], meta_out: DynCertSecret&, crt_out: u8[>..]&, key_out: u8[>..]&) -> i64 {
    if !segment(ns) || !node_name(name) { return -1; }
    var body = str("");
    let code = addon_io(c, "GET", str("/api/v1/namespaces/", ns, "/secrets/", name), "", body);
    if code != 200 { return code; }
    var m = DynCertSecret { .. }; var crt = str(""); var key = str("");
    if !dyn_secret_decode(body, m, crt, key) || m.ns[..] != ns || m.name[..] != name { return -4; }
    meta_out = m;
    crt_out.clear(); crt_out.append(crt);
    key_out.clear(); key_out.append(key);
    return 0;
}
fn dyn_secret_create(c: const AddonClient&, meta: const DynCertSecret&, crt_pem: const u8[:], key_pem: const u8[:], out_meta: DynCertSecret&) -> i64 {
    if meta.revision.len != 0 { return -1; }
    let doc = dyn_secret_doc(meta, crt_pem, key_pem);
    if doc.len == 0 { return -4; }
    var body = str("");
    let code = addon_io(c, "POST", str("/api/v1/namespaces/", meta.ns, "/secrets"), doc, body);
    if code != 201 { return code; }
    var m = DynCertSecret { .. }; var crt = str(""); var key = str("");
    if !dyn_secret_decode(body, m, crt, key) || m.ns[..] != meta.ns[..] || m.name[..] != meta.name[..] { return -4; }
    out_meta = m;
    return 0;
}
fn dyn_secret_update(c: const AddonClient&, meta: const DynCertSecret&, crt_pem: const u8[:], key_pem: const u8[:], out_meta: DynCertSecret&) -> i64 {
    if !token(meta.revision, 255) { return -1; }
    let doc = dyn_secret_doc(meta, crt_pem, key_pem);
    if doc.len == 0 { return -4; }
    var body = str("");
    let code = addon_io(c, "PUT", str("/api/v1/namespaces/", meta.ns, "/secrets/", meta.name), doc, body);
    if code != 200 { return code; }
    var m = DynCertSecret { .. }; var crt = str(""); var key = str("");
    if !dyn_secret_decode(body, m, crt, key) || m.ns[..] != meta.ns[..] || m.name[..] != meta.name[..] { return -4; }
    out_meta = m;
    return 0;
}
