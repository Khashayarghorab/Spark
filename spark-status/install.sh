#!/bin/bash
# Installs or updates Spark Control. Run with: sudo bash ~/spark-status/install.sh
set -e
SRC="$(cd -- "$(dirname -- "$0")" && pwd)"
install -d -m 755 /opt/spark-status
install -m 755 -o root -g root "$SRC/spark_status.py" /opt/spark-status/
install -m 644 -o root -g root "$SRC/status.html" /opt/spark-status/
install -m 644 -o root -g root "$SRC/spark-status.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable spark-status >/dev/null
systemctl restart spark-status
sleep 12
echo "SERVICE: $(systemctl is-active spark-status) / $(systemctl is-enabled spark-status)"
ls -l /run/spark-status/web.sock
curl -s --unix-socket /run/spark-status/web.sock -o /dev/null -w 'PAGE_HTTP %{http_code}\n' http://localhost/status/
curl -s --unix-socket /run/spark-status/web.sock -o /dev/null -w 'API_HTTP %{http_code}\n' http://localhost/status/api/status
echo "DONE. You can close this terminal."
