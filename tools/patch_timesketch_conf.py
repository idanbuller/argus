"""Patch the extracted Timesketch config for the lab stack (postgres, redis, secret, uploads)."""

import secrets
import sys
from pathlib import Path

p = Path(sys.argv[1] if len(sys.argv) > 1 else "lab/data/images/timesketch/timesketch.conf")
t = p.read_text(encoding="utf-8-sig")

t = t.replace('SECRET_KEY = "<KEY_GOES_HERE>"', 'SECRET_KEY = "%s"' % secrets.token_hex(32))
t = t.replace("postgresql://<USERNAME>:<PASSWORD>@localhost/timesketch",
              "postgresql://timesketch:arguslab@postgres/timesketch")
t = t.replace("UPLOAD_ENABLED = False", "UPLOAD_ENABLED = True")

if "REDIS_URL" in t:
    import re
    t = re.sub(r'REDIS_URL\s*=\s*".*?"', 'REDIS_URL = "redis://redis:6379/0"', t)
else:
    t += '\nREDIS_URL = "redis://redis:6379/0"\n'

p.write_text(t, encoding="utf-8")
for line in t.splitlines():
    if line.startswith(("SECRET_KEY", "SQLALCHEMY_DATABASE_URI", "OPENSEARCH_HOSTS", "REDIS_URL", "UPLOAD_ENABLED")):
        print(line.strip()[:90])
