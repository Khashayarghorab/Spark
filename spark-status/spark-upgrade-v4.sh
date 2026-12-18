#!/bin/bash
# Spark Control v4: install files, let JupyterHub read its allowed users from Spark Control, with rollback.
# Run detached: sudo systemd-run --unit=spark-upgrade --collect --quiet bash "$PWD"/spark-upgrade-v4.sh
set -u
SRC="$(cd -- "$(dirname -- "$0")" && pwd)"
CFG=/etc/jupyterhub/jupyterhub_config.py
USERS_JSON=/var/lib/spark-status/hub-users.json
TS=$(date +%Y%m%d-%H%M%S)
BAK="$CFG.before-spark-control-v4-$TS"
say(){ echo "[spark-upgrade] $*"; }

say "1/4 Installing Spark Control files"
bash "$SRC/install.sh" || { say "FAILED: install.sh"; say "RESULT: FAILED"; exit 1; }
sleep 3
for u in hostadmin director lab_lead researcher_a researcher_b; do
  grep -q "\"$u\"" "$USERS_JSON" 2>/dev/null || { say "FAILED: $USERS_JSON is missing $u"; cat "$USERS_JSON"; say "RESULT: FAILED"; exit 1; }
done
say "hub-users.json: $(cat "$USERS_JSON")"

say "2/4 Updating JupyterHub config (backup: $BAK)"
cp -p "$CFG" "$BAK"
if ! grep -q "Spark Control: allowed users" "$CFG"; then
  /opt/jupyterhub/bin/python - "$CFG" <<'PYEOF'
import sys
path = sys.argv[1]
s = open(path).read()
block = '''import json as _spark_json
try:
    # Spark Control: allowed users (managed on the Admin page)
    with open("/var/lib/spark-status/hub-users.json") as _f:
        c.Authenticator.allowed_users = set(_spark_json.load(_f))
except Exception as _e:
    print("Spark Control: keeping allowed_users from this file:", _e)
'''
marker = "# ---- END Spark Control ----"
assert s.count(marker) == 1
s = s.replace(marker, block + marker)
open(path, "w").write(s)
PYEOF
fi
/opt/jupyterhub/bin/python -c "compile(open('$CFG').read(), '$CFG', 'exec')" || { cp -p "$BAK" "$CFG"; say "FAILED: config syntax, restored"; say "RESULT: FAILED"; exit 1; }

rollback(){ say "ROLLING BACK: $1"; cp -p "$BAK" "$CFG"; systemctl restart jupyterhub; sleep 8; say "After rollback: $(systemctl is-active jupyterhub)"; say "RESULT: ROLLED BACK"; exit 1; }

say "3/4 Restarting JupyterHub"
systemctl restart jupyterhub
ok=0
for i in $(seq 1 30); do
  sleep 2
  if [ "$(systemctl is-active jupyterhub)" = active ] && [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/hub/login)" = 200 ]; then ok=1; break; fi
done
[ $ok = 1 ] || rollback "Hub did not come back"
journalctl -u jupyterhub --since "-1 min" --no-pager | grep -q "keeping allowed_users" && rollback "Hub could not read hub-users.json"

say "4/4 Checks"
journalctl -u jupyterhub --since "-2 min" --no-pager | grep -iE "error|traceback" | tail -5
say "RESULT: OK"
