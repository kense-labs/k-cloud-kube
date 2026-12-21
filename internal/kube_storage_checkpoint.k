namespace kube_storage_checkpoint;
import std;
import os;
import .kube_digest_sha2;

// One replacement value spans 1..152 pages. All integers are big endian.
// Page = magic, revision, total bytes, index, parent digest, 432 data bytes, SHA-256.
struct Cursor { revision: i64 = 0, digest: u8[32] = [0; 32] }
fn checkpoint_diagnostic(code: i64) -> const u8[:] {
    if code == 0 { return "ok"; }
    if code == 1 { return "invalid argument or limit"; }
    if code == 2 { return "damaged checkpoint page"; }
    if code == 3 { return "revision gap or parent mismatch"; }
    if code == 4 { return "checkpoint I/O failure"; }
    if code == 5 { return "revision conflict"; }
    return "unknown checkpoint error";
}
fn put32(page: u8[:], at: i64, n: i64) {
    for i in 4 { page[at + 3 - i] = (n >> (8 * i)) as! u8; }
}
fn get32(page: const u8[:], at: i64) -> i64 {
    var n: i64 = 0;
    for i in 4 { n = 256 * n + page[at + i]; }
    return n;
}
inline fn valid_cursor(c: const Cursor&) -> bool {
    let zero: u8[32] = [0; 32];
    return c.revision >= 0 && c.revision <= 4096 && ((c.revision == 0) == (c.digest[..] == zero[..]));
}
fn encode_checkpoint(parent: const Cursor&, data: const u8[:], out: u8[>..]&) -> i64 {
    if !valid_cursor(parent) || parent.revision >= 4096 || data.len == 0 || data.len > 65536 || out.len != 0 { return 1; }
    for j in (data.len + 431) / 432 {
        var page: u8[512] = [0; 512];
        put32(page, 0, 0x4b435031);
        put32(page, 4, parent.revision + 1);
        put32(page, 8, data.len);
        put32(page, 12, j);
        for i in 32 { page[16 + i] = parent.digest[i]; }
        for i in min(432, data.len - j * 432) { page[48 + i] = data[j * 432 + i]; }
        let checksum = kube_digest_sha2::sha256(page[..480]);
        for i in 32 { page[480 + i] = checksum[i]; }
        out.append(page);
    }
    return 0;
}
// Replay complete transactions only. Publish the final value after all pages validate.
fn restore_checkpoint(input: const u8[:], cursor: Cursor&, out: u8[>..]&) -> i64 {
    if !valid_cursor(cursor) || out.len != 0 || input.len == 0 || input.len > 16777216 { return 1; }
    if input.len % 512 != 0 { return 2; }
    var staged = cursor;
    var data = str("");
    var pos = 0;
    while pos < input.len {
        let len = get32(input, pos + 8);
        if len < 1 || len > 65536 { return 2; }
        let count = (len + 431) / 432;
        let end = pos + count * 512;
        if end > input.len { return 2; }
        data.clear();
        for j in count {
            let start = pos + j * 512;
            let page = input[start..start + 512];
            let checksum = kube_digest_sha2::sha256(page[..480]);
            if checksum[..] != page[480..] || get32(page, 0) != 0x4b435031 || get32(page, 8) != len || get32(page, 12) != j { return 2; }
            if staged.revision >= 4096 || get32(page, 4) != staged.revision + 1 || page[16..48] != staged.digest[..] { return 3; }
            let used = min(432, len - j * 432);
            for byte in page[48 + used..480] { if byte != 0 { return 2; } }
            data.append(page[48..48 + used]);
        }
        staged.digest = kube_digest_sha2::sha256(input[pos..end]);
        staged.revision += 1;
        pos = end;
    }
    out.append(data);
    cursor = staged;
    return 0;
}
inline fn trusted_directory(root: const u8[:]) -> bool {
    return root.len > 0 && root.len <= 3800 && !contains(root, 0) && stat_kind(root, false) == 2;
}
inline fn object_name(wire: const u8[:]) -> u8[>..] {
    let hex = kube_digest_sha2::sha256_hex(wire);
    return str("data-", hex);
}
fn read_revision(root: const u8[:], index: i64, cursor: Cursor&, out: u8[>..]&) -> i64 {
    let link = str(root, "/commit-", index);
    var name = str("");
    if stat_kind(link, false) != 3 || !readlink(link, name) { return 3; }
    if name.len != 69 || !starts_with(name, "data-") { return 2; }
    for b in name[5..] { if !(b >= 48 && b <= 57) && !(b >= 97 && b <= 102) { return 2; } }
    let path = str(root, "/", name);
    if stat_kind(path, false) != 1 || stat_size(path, false) > 77824 { return 2; }
    var wire = str("");
    if !read_file(path, wire) { return 4; }
    if wire.len < 512 || object_name(wire) != name[..] { return 2; }
    var next = cursor;
    var data = str("");
    let rc = restore_checkpoint(wire, next, data);
    if rc != 0 { return rc; }
    if next.revision != index { return 3; }
    cursor = next;
    out.clear();
    out.append(data);
    return 0;
}
// A trusted caller may pin a known prefix. A new empty directory returns revision zero.
fn reopen(root: const u8[:], cursor: Cursor&, out: u8[>..]&) -> i64 {
    if !trusted_directory(root) || !valid_cursor(cursor) || out.len != 0 { return 1; }
    var names = str("");
    if !list_dir(root, names) { return 4; }
    var last: i64 = 0;
    for name in split(names, 10) {
        if !starts_with(name, "commit-") { continue; }
        if name.len > 11 { return 3; }
        let n, ok = parse_int(name[7..]);
        if !ok || n <= 0 || n > 4096 || name != str("commit-", n) { return 3; }
        last = max(last, n);
    }
    if last < cursor.revision { return 3; }
    var staged = Cursor { .. };
    var data = str("");
    for i in last {
        let rc = read_revision(root, i + 1, staged, data);
        if rc != 0 { return rc; }
        if staged.revision == cursor.revision && staged.digest[..] != cursor.digest[..] { return 3; }
    }
    cursor = staged;
    out.append(data);
    return 0;
}
// Atomic creation of the next symlink selects one complete object, without a held lock.
fn commit(root: const u8[:], cursor: Cursor&, data: const u8[:]) -> i64 {
    var wire = str("");
    let rc = encode_checkpoint(cursor, data, wire);
    if rc != 0 { return rc; }
    var head = cursor;
    var old = str("");
    let status = reopen(root, head, old);
    if status != 0 { return status; }
    if head.revision != cursor.revision { return 5; }
    let name = object_name(wire);
    let path = str(root, "/", name);
    let kind = stat_kind(path, false);
    if kind == 0 {
        if !write_file_atomic(path, wire) { return 4; }
    } else {
        var existing = str("");
        if kind != 1 || stat_size(path, false) != wire.len || !read_file(path, existing) || existing[..] != wire[..] { return 2; }
    }
    let link = str(root, "/commit-", head.revision + 1);
    if !symlink(name, link) { return if stat_kind(link, false) != 0 { 5 } else { 4 }; }
    cursor.revision += 1;
    cursor.digest = kube_digest_sha2::sha256(wire);
    return 0;
}
