#!/bin/bash
# Spark Control v3: install files, switch JupyterHub to SystemdSpawner (per-user limits) with automatic rollback.
# Run detached: sudo systemd-run --unit=spark-upgrade --collect --quiet bash "$PWD"/spark-upgrade.sh
set -u
SRC="$(cd -- "$(dirname -- "$0")" && pwd)"
CFG=/etc/jupyterhub/jupyterhub_config.py
TS=$(date +%Y%m%d-%H%M%S)
BAK="$CFG.before-spark-control-$TS"
say(){ echo "[spark-upgrade] $*"; }

say "1/5 Installing Spark Control files"
bash "$SRC/install.sh" || { say "FAILED: install.sh"; say "RESULT: FAILED"; exit 1; }

say "2/5 Installing jupyterhub-systemdspawner"
/opt/jupyterhub/bin/python -m pip install -q --disable-pip-version-check "jupyterhub-systemdspawner==1.0.2" || { say "FAILED: pip"; say "RESULT: FAILED"; exit 1; }
/opt/jupyterhub/bin/python -c "import systemdspawner" || { say "FAILED: import"; say "RESULT: FAILED"; exit 1; }

say "3/5 Updating JupyterHub config (backup: $BAK)"
cp -p "$CFG" "$BAK"
if ! grep -q "BEGIN Spark Control" "$CFG"; then
cat >> "$CFG" <<'CFGEOF'

# ---- BEGIN Spark Control (per-user limits, notices) ----
import pwd as _spark_pwd
c.JupyterHub.spawner_class = "systemdspawner.SystemdSpawner"
c.JupyterHub.cleanup_servers = False
c.SystemdSpawner.unit_name_template = "jupyter-{USERNAME}-singleuser"
c.SystemdSpawner.isolate_devices = False
c.SystemdSpawner.isolate_tmp = False
c.SystemdSpawner.disable_user_sudo = False
c.SystemdSpawner.default_shell = "/bin/bash"


def _spark_pre_spawn(spawner):
    # Run each user's JupyterLab inside their own user slice, so one limit
    # covers JupyterLab, remote desktop and SSH together.
    spawner.slice = "user-%d.slice" % _spark_pwd.getpwnam(spawner.user.name).pw_uid


c.Spawner.pre_spawn_hook = _spark_pre_spawn
c.JupyterHub.template_paths = ["/var/lib/spark-status/hub-templates"]
# ---- END Spark Control ----
CFGEOF
fi
/opt/jupyterhub/bin/python -c "compile(open('$CFG').read(), '$CFG', 'exec')" || { cp -p "$BAK" "$CFG"; say "FAILED: config syntax, restored"; say "RESULT: FAILED"; exit 1; }

rollback(){ say "ROLLING BACK: $1"; cp -p "$BAK" "$CFG"; systemctl restart jupyterhub; sleep 8; say "After rollback: $(systemctl is-active jupyterhub)"; say "RESULT: ROLLED BACK"; exit 1; }

say "4/5 Restarting JupyterHub"
systemctl restart jupyterhub
ok=0
for i in $(seq 1 30); do
  sleep 2
  if [ "$(systemctl is-active jupyterhub)" = active ] && [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/hub/login)" = 200 ]; then ok=1; break; fi
done
[ $ok = 1 ] || rollback "Hub did not come back"
code=$(curl -s -o /run/spark-login.html -w '%{http_code}' http://127.0.0.1:8000/hub/login)
[ "$code" = 200 ] || rollback "login page HTTP $code"
grep -qi "<html" /run/spark-login.html || rollback "login page empty"
rm -f /run/spark-login.html

say "5/5 Checks"
journalctl -u jupyterhub --since "-2 min" --no-pager | grep -iE "error|traceback" | tail -5
say "RESULT: OK"
