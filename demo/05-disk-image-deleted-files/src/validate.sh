#!/bin/bash
# Runs INSIDE debian:trixie-slim. Analyses files/usb_stick.img.gz the way the agent would.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends sleuthkit ewf-tools file unzip >/dev/null
gzip -dc /w/files/usb_stick.img.gz > /tmp/usb_stick.img; E=/tmp/usb_stick.img
O=/tmp/out; mkdir -p $O
h() { echo; echo "===== $* ====="; }

h "img_stat / fsstat";  img_stat $E | head -5; fsstat $E | grep -E "File System Type|Volume Name|Volume Serial"
h "fls -r -p (all)";    fls -r -p $E
h "fls -r -d -p (deleted only)"; fls -r -d -p $E

inode() { fls -r -p $E | grep -F "$1" | head -1 | sed -E "s/^[^0-9]*([0-9]+)-.*/\1/"; }
for f in customer_list_FULL.csv export.zip notes.txt; do
  n=$(fls -r -d -p $E | grep -F "Transfer/$f" | head -1 | sed -E "s/^[^0-9]*([0-9]+)-.*/\1/")
  h "icat $f (inode $n)"; istat $E $n | grep -E "Allocated|Not Allocated|Name:|Created|File Modified|MFT Modified|Accessed|Size" | head -20
  icat $E $n > $O/$f; ls -l $O/$f; file $O/$f; sha256sum $O/$f
done
h "recovered notes.txt";            cat $O/notes.txt
h "recovered customer csv";         head -3 $O/customer_list_FULL.csv; echo "rows (excl header): $(($(wc -l < $O/customer_list_FULL.csv)-1))"
h "recovered export.zip";           unzip -l $O/export.zip; unzip -p $O/export.zip contracts_summary_2027.txt

h "tsk_recover (deleted only, default)"; mkdir -p $O/rec && tsk_recover $E $O/rec && find $O/rec -type f | sort

h "ADS: readme.txt";    n=$(inode "readme.txt"); istat $E $n | sed -n '/Attributes:/,$p'
echo "-- stream hidden --"; icat $E "$(fls -r -p $E | grep -F "readme.txt:hidden" | sed -E "s/^[^0-9]*([0-9-]+):.*/\1/")"
echo "-- default stream --"; icat $E $n

h "magic check (file) on all allocated files"
mkdir -p $O/all && tsk_recover -a $E $O/all >/dev/null
( cd $O/all && find . -type f | sort | while read -r f; do printf '%-45s %s\n' "$f" "$(file -b "$f" | cut -c1-60)"; done )
echo "-- drivers/usbcore.dll strings --"; grep -a -o "/Title ([^)]*)" $O/all/drivers/usbcore.dll

h "mactime timeline (UTC)"
fls -r -m / $E > $O/body.txt
mactime -b $O/body.txt -z UTC -d 2>/dev/null | cut -d, -f1-3,8 | grep -E "^(Mon|Tue|Wed) Nov 1[678] 2026" | grep -vF "/$"
