"""Find which setting is blocking index creation on the lab cluster."""

import json
import urllib.request

BASE = "http://127.0.0.1:9200"


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=30) as r:
        return json.loads(r.read())


s = get("/_cluster/settings?include_defaults=true&flat_settings=true")
for scope in ("persistent", "transient", "defaults"):
    for k, v in (s.get(scope) or {}).items():
        if "block" in k.lower() or "auto_create" in k.lower():
            print(scope, k, "=", v)

health = get("/_cluster/health")
print("health:", health.get("status"), "unassigned:", health.get("unassigned_shards"))

alloc = get("/_cat/allocation?format=json")
print("allocation:", [(a.get("shards"), a.get("disk.percent"), a.get("disk.avail")) for a in alloc])
