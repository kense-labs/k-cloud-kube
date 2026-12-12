import std;
import cloud_kube from "..";
import net;
fn main() {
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
