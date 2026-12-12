namespace cloud_kube;
import std;
import net;
import .internal.http_client;
import .internal.val;
struct Snapshot { names: u8[..253][32] = [""; 32], count: i64 = 0, version: u8[..255] = "" }
fn segment(s: const u8[:]) -> bool {
    if s.len < 1 || s.len > 253 || !ascii::is_alnum(s[0]) || !ascii::is_alnum(s[s.len - 1]) { return false; }
    for c in s { if !ascii::is_alnum(c) && c != '-' && c != '.' { return false; } }
    return find(s, "..") < 0;
}
fn kube_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; } if rc > 0 { return "service refused"; } if rc == -3 { return "timeout"; }
    if rc == -4 { return "invalid list"; } if rc == -5 { return "pagination required"; } return "transport or request error";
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
