# Demo 05 - Deleted evidence on a USB stick

What this shows: the agent recovers deleted files from an NTFS disk image, finds a hidden stream and a disguised file, and builds a timeline of what an insider did.

## Upload
`files/usb_stick.img.gz` (166 KB gzip, unpacks to a 24 MiB raw NTFS volume, label `ALEX_USB`, no partition table)

## Prompt
> This is an image of a USB stick from an insider investigation. Recover anything deleted, show me a timeline and tell me what the user did.

Follow-up (optional):
> Check every file for hidden data or a wrong file extension, and give me the timeline as a CSV.

## A good answer contains
All times are UTC, as stored on the volume. Local time (CET) is UTC+1. The image was built with a fake clock that runs about 1 s early, so `crtime` shows e.g. 21:41:14 where the script says 21:41:15. Report times to the minute.

Deleted files, all in `\Transfer\` (fls shows them `*` deleted, MFT 75/76/79). All 3 can be fully recovered with `icat` or `tsk_recover`:
- `customer_list_FULL.csv` (16,925 bytes): 200 customer rows (C00001-C00200, fake names like "Alice Example", e-mails on example.com/.org/.net, contract values, account manager Alex Demo). Created on the stick Tue 17 Nov 21:41. Its `$SI` modified time is **17:52**, earlier than the creation, which shows it was copied from a file exported earlier that day.
- `export.zip` (3,465 bytes, created 21:43): contains `customer_list_FULL.csv` and `contracts_summary_2027.txt` (top 5 renewals, e.g. C00017 Olivia Example 495000).
- `notes.txt` (228 bytes, resident in the MFT, created 21:52, modified Wed 18 Nov 07:49):
  "send to private mail before Friday -> **alex.demo.private@mailbox.test**", "delete everything on the stick after sending", "backup link: see readme", and the last line, added next morning: "**sent 07:48, wiping stick now**".

Hidden and disguised data:
- ADS **`readme.txt:hidden`** (87 bytes, written Tue 21:55): `backup upload (if mail bounces): https://share.quickdrop.test/u/7Hk2pQ/heron-customers`. The visible readme.txt is just "belongs to Alex Demo, please return".
- **`\drivers\usbcore.dll`** is really a **PDF** (magic `%PDF-1.4`), Title "Board pay review 2026 - CONFIDENTIAL". Created 21:46 in the root, `drivers\` made at 21:47, moved/renamed at 21:48 (the file's `$SI` ctime and `drivers` mtime are both 21:48:12).

Timeline (story):
- Mon 16 Nov 08:12-08:31: normal work: `Projects\` with status report, milestones, meeting notes ("Customer data must stay in the CRM test tenant. No local copies."). 13:02-13:05 `Photos\IMG_0412-0414.png`. 15:47 readme.txt.
- Tue 17 Nov 10:15: `heron_budget_v2.csv` (normal).
- **Tue 17 Nov 21:38-21:55 (evening session, 22:38-22:55 CET)**: `Transfer\` made 21:38, customer list 21:41, export.zip 21:43, pay-review PDF 21:46, disguised as `drivers\usbcore.dll` 21:48, notes.txt 21:52, hidden ADS URL 21:55.
- **Wed 18 Nov 07:49**: notes.txt edited ("sent 07:48"). **07:56**: the three files deleted (`Transfer` directory mtime/ctime 07:56:14 is the deletion marker; there is no USN journal).

Conclusion: Alex Demo copied the full customer list and contract summary to the stick late on 17 Nov, hid a confidential PDF as a DLL, left an exfil upload URL in an ADS, mailed the data to a private address, then deleted the evidence the next morning. The PDF and the ADS were not cleaned up.

## Tools it will likely use
gunzip, sleuthkit (`fsstat`, `fls -r -d -p`, `istat`, `icat`, `tsk_recover`, `fls -m` + `mactime`), `file`, unzip, strings. Others work too: dissect.target, MFTECmd on the extracted `$MFT` (`icat img 0 > mft`), python.

## Expected run time
1-2 minutes.

## What was validated
Checked with sleuthkit 4.12.1 in a `debian:trixie-slim` container (same apt packages as the sandbox). See `src/validate.sh`, output in `src/validate.out`. Every fact above came out of these commands:
```
gzip -dc usb_stick.img.gz > usb_stick.img
fsstat usb_stick.img                       # NTFS, label ALEX_USB
fls -r -p usb_stick.img                    # whole tree, incl. readme.txt:hidden (72-128-4)
fls -r -d -p usb_stick.img                 # deleted: 75, 76, 79 under Transfer/
istat usb_stick.img 75                     # $SI + $FN times
icat usb_stick.img 75 > customer_list_FULL.csv   # 200 rows
icat usb_stick.img 76 > export.zip; unzip -l export.zip
icat usb_stick.img 79                      # notes.txt text
tsk_recover usb_stick.img out/             # recovers the same 3 files
icat usb_stick.img 72-128-4                # ADS content
tsk_recover -a usb_stick.img all/; file all/drivers/usbcore.dll   # PDF document
fls -r -m / usb_stick.img > body; mactime -b body -z UTC -d
```
Not validated: running the demo in the real LibreChat sandbox. Also, `fls` lists 8 empty `$OrphanFiles/OrphanFile-16..23` entries. These are the reserved, unused MFT records every fresh NTFS volume has, not evidence.

## How it was made / safety
- `src/build.sh` runs `src/build_image.sh` in a privileged `debian:trixie-slim` container: `mkntfs` on a 24 MiB file, mounted with `ntfs-3g` (FUSE). Every file operation runs under libfaketime, so the `$SI` and `$FN` times are both "real" for the story. Content comes from `src/make_content.py` (stdlib only).
- An E01 (ewfacquire) was tried first. Sleuthkit 4.12.1 in trixie segfaulted on it (`img_stat`) or listed nothing (`fls`), so the image ships as gzip'd raw. (The cause was Debian's libewf exporting its own old libbfio; since blueteam8 the sandbox reads E01, and since blueteam9 libewf is linked first in the Sleuth Kit binaries. The demo stays raw.)
- All data is synthetic: fake people (Example/Sample/Dummy surnames), example.* and .test domains, no real organisation, no executable code (the ".dll" is a 1-page text PDF).
