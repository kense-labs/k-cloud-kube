import std;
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
}
