#!/bin/bash
# Runs INSIDE a privileged debian:trixie container (see build.sh).
# Builds a 24 MiB NTFS volume with ntfs-3g, every operation done under
# libfaketime so $STANDARD_INFORMATION *and* $FILE_NAME times tell the story.
# All times are UTC.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends ntfs-3g libfaketime python3 fuse3 >/dev/null

W=/w
STAGE=/tmp/stage
IMG=/tmp/usb_stick.img
MNT=/mnt/usb
python3 $W/src/make_content.py $STAGE

LIB=$(ls /usr/lib/*/faketime/libfaketime.so.1 | head -1)
FT=/tmp/faketime
export FAKETIME_DONT_FAKE_MONOTONIC=1
at() { echo "@$1" > $FT; sleep 0.3; }           # set the fake clock for the ntfs-3g daemon

# --- Day 1: Mon 2026-11-16 -------------------------------------------------
truncate -s 24M $IMG
LD_PRELOAD=$LIB FAKETIME="@2026-11-16 08:05:00" mkntfs -q -F -f -L "ALEX_USB" -c 4096 $IMG >/dev/null
at "2026-11-16 08:10:00"
mkdir -p $MNT
LD_PRELOAD=$LIB FAKETIME_TIMESTAMP_FILE=$FT FAKETIME_NO_CACHE=1 \
  ntfs-3g -o streams_interface=windows,noatime $IMG $MNT

at "2026-11-16 08:12:04"; mkdir $MNT/Projects
at "2026-11-16 08:14:31"; cp $STAGE/heron_status_report.txt $MNT/Projects/
at "2026-11-16 08:20:12"; cp $STAGE/heron_milestones.csv $MNT/Projects/
at "2026-11-16 08:31:47"; cp $STAGE/meeting_notes_2026-11-16.txt $MNT/Projects/
at "2026-11-16 13:02:10"; mkdir $MNT/Photos
at "2026-11-16 13:03:22"; cp $STAGE/IMG_0412.png $MNT/Photos/
at "2026-11-16 13:04:05"; cp $STAGE/IMG_0413.png $MNT/Photos/
at "2026-11-16 13:05:40"; cp $STAGE/IMG_0414.png $MNT/Photos/
at "2026-11-16 15:47:09"; cp $STAGE/readme.txt $MNT/

# --- Day 2: Tue 2026-11-17 -------------------------------------------------
at "2026-11-17 10:15:33"; cp $STAGE/heron_budget_v2.csv $MNT/Projects/
# evening session
at "2026-11-17 21:38:02"; mkdir $MNT/Transfer
at "2026-11-17 21:41:15"; cp $STAGE/customer_list_FULL.csv $MNT/Transfer/
#   keep the source "last written" time like a Windows copy does (exported from CRM at 17:52)
at "2026-11-17 21:41:16"; touch -m -d "2026-11-17 17:52:00 UTC" $MNT/Transfer/customer_list_FULL.csv
at "2026-11-17 21:43:50"; cp $STAGE/export.zip $MNT/Transfer/
at "2026-11-17 21:46:20"; cp $STAGE/Board_pay_review_2026.pdf $MNT/
at "2026-11-17 21:47:05"; mkdir $MNT/drivers
at "2026-11-17 21:48:12"; mv $MNT/Board_pay_review_2026.pdf $MNT/drivers/usbcore.dll
at "2026-11-17 21:52:30"; cp $STAGE/notes_v1.txt $MNT/Transfer/notes.txt
at "2026-11-17 21:55:41"; cat $STAGE/ads_hidden.txt > "$MNT/readme.txt:hidden"

# --- Day 3: Wed 2026-11-18 -------------------------------------------------
at "2026-11-18 07:49:18"; cat $STAGE/notes_v2.txt > $MNT/Transfer/notes.txt
at "2026-11-18 07:56:02"; rm $MNT/Transfer/export.zip
at "2026-11-18 07:56:09"; rm $MNT/Transfer/customer_list_FULL.csv
at "2026-11-18 07:56:15"; rm $MNT/Transfer/notes.txt
at "2026-11-18 07:58:00"; sync
umount $MNT
sleep 1

# --- E01 ---------------------------------------------------------------------
# Shipped as gzip'd raw: an E01 made with ewfacquire 20140816 made sleuthkit
# 4.12.1 (Debian trixie) segfault / list nothing (img_stat, fls), so no E01.
gzip -9 -c $IMG > $W/files/usb_stick.img.gz
ls -l $W/files/
