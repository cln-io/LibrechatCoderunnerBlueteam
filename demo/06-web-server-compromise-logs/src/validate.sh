#!/bin/sh
# Validate answer-key facts: unzip, grep/awk, duckdb SQL. Run: sh src/validate.sh
set -e
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD":/w:ro python:3.13-slim sh -c '
pip -q install duckdb >/dev/null 2>&1; mkdir /x && cd /x && python3 -m zipfile -e /w/files/webserver_logs.zip . && wc -l *.log
echo "== top 404 IPs"; awk "\$9==404{print \$1}" access.log | sort | uniq -c | sort -rn | head -3
echo "== upload + webshell + exfil"; grep -E "^198.51.100.23 " access.log | cut -c1-140
echo "== ssh"; grep -c "Failed password.*192.0.2.150" auth.log; grep -E "Accepted password|useradd|usermod|COMMAND=" auth.log | grep -v "alex\|10.20.8.30"
echo "== cron"; grep -m1 -n "k.sh" cron.log; grep -c "k.sh" cron.log; grep REPLACE cron.log
python3 - <<PY
import duckdb, base64, urllib.parse
con=duckdb.connect()
con.sql(r"""CREATE TABLE web AS SELECT r.ip, strptime(r.ts,'"'"'%d/%b/%Y:%H:%M:%S %z'"'"') ts, r.method, r.path, r.status::INT status, r.bytes::BIGINT bytes, r.ua FROM (
 SELECT regexp_extract(line, '"'"'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d+) (\d+) "[^"]*" "([^"]*)"'"'"', ['"'"'ip'"'"','"'"'ts'"'"','"'"'method'"'"','"'"'path'"'"','"'"'status'"'"','"'"'bytes'"'"','"'"'ua'"'"']) r
 FROM read_csv('"'"'access.log'"'"', columns={'"'"'line'"'"':'"'"'VARCHAR'"'"'}, delim='"'"'\t'"'"', quote='"'"''"'"', escape='"'"''"'"', header=false))""")
print(con.sql("SELECT ip, count(*) n, count(*) FILTER (status=404) n404, min(ts), max(ts), any_value(ua) FROM web GROUP BY ip ORDER BY n404 DESC LIMIT 3"))
print(con.sql("SELECT ip, count(*) n, min(ts), max(ts) FROM web WHERE path LIKE '"'"'/search?q=%'"'"' AND (upper(url_decode(path)) LIKE '"'"'%UNION%SELECT%'"'"' OR upper(url_decode(path)) LIKE '"'"'%SLEEP(%'"'"' OR path LIKE '"'"'%\%27%'"'"' ESCAPE '"'"'\\'"'"') GROUP BY ip"))
print(con.sql("SELECT ts, ip, path, bytes FROM web ORDER BY bytes DESC LIMIT 2"))
for (p,) in con.sql("SELECT path FROM web WHERE path LIKE '"'"'/uploads/%.php?c=%'"'"' ORDER BY ts").fetchall():
    print(base64.b64decode(urllib.parse.unquote(p.split("c=")[1])).decode())
PY
'
