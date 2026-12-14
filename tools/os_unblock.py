"""Raise OpenSearch disk watermarks (lab host is >85% full) and create the argus-events index."""

import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:9200"


def put(path, payload):
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(), method="PUT",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()[:200].decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300].decode()


print("watermarks:", put("/_cluster/settings", {"persistent": {
    "cluster.routing.allocation.disk.watermark.low": "92%",
    "cluster.routing.allocation.disk.watermark.high": "95%",
    "cluster.routing.allocation.disk.watermark.flood_stage": "97%"}}))

print("create index:", put("/argus-events", {"settings": {"number_of_shards": 1, "number_of_replicas": 0}}))

with urllib.request.urlopen(BASE + "/_cluster/health", timeout=20) as r:
    print("health:", json.loads(r.read()).get("status"))
