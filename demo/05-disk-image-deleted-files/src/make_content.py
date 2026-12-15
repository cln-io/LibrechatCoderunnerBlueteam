#!/usr/bin/env python3
"""Generate the synthetic file contents for the USB-stick demo (stdlib only).

Usage: make_content.py OUTDIR
Everything is fake: names are "<Firstname> Example/Sample/...", e-mails on
example.com/.org/.net, the private address and URL on .test domains.
"""
import os
import random
import struct
import sys
import zipfile
import zlib

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
rnd = random.Random(20261117)


def w(name, data):
    p = os.path.join(out, name)
    with open(p, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())


# ---------- normal project documents ----------
w("heron_status_report.txt", """Project HERON - weekly status report
Week 47 / 2026          Author: Alex Demo

Overall status: GREEN

Done this week
- Requirements workshop with the sample customer group (12 participants)
- Draft data model reviewed
- Test environment heron-test.example ready

Next week
- Interface specification v0.3
- Budget review (see heron_budget_v2.csv)

Risks
- Key reviewer on leave 23-27 Nov
""")

w("heron_milestones.csv", """milestone,owner,due,status
Kick-off,Alex Demo,2026-10-05,done
Requirements,Sam Sample,2026-11-20,in progress
Interface spec,Alex Demo,2026-12-11,planned
Pilot,Robin Placeholder,2027-02-15,planned
Go-live,Sam Sample,2027-04-01,planned
""")

w("meeting_notes_2026-11-16.txt", """Meeting notes - HERON steering, 2026-11-16
Present: Alex Demo, Sam Sample, Robin Placeholder

1. Status green, no escalations.
2. Customer data must stay in the CRM test tenant. No local copies.
3. Next steering 2026-11-30.
""")

w("heron_budget_v2.csv", """item,q4_2026_eur,q1_2027_eur
Licences,12000,12000
Consultancy,30000,22000
Hardware,8000,0
Training,2500,4000
""")

w("readme.txt", """This USB stick belongs to Alex Demo (HERON project).
If found, please return to the service desk, room X-000.
""")


# ---------- tiny PNG photos ----------
def png(width, height, rgb_fn):
    raw = b"".join(
        b"\x00" + b"".join(bytes(rgb_fn(x, y)) for x in range(width))
        for y in range(height)
    )

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\x00synthetic demo photo")
            + chunk(b"IDAT", zlib.compress(raw, 9))
            + chunk(b"IEND", b""))


w("IMG_0412.png", png(64, 48, lambda x, y: (x * 4, y * 5, 120)))        # gradient
w("IMG_0413.png", png(64, 48, lambda x, y: (30, 140 + (x ^ y) % 60, 60)))  # green-ish
w("IMG_0414.png", png(64, 48, lambda x, y: (200, 200, 255) if y < 30 else (90, 70, 40)))  # "sky/ground"


# ---------- sensitive: customer list (deleted later) ----------
first = ["Alice", "Bob", "Carol", "David", "Erin", "Frank", "Grace", "Heidi", "Ivan", "Judy",
         "Mallory", "Niaj", "Olivia", "Peggy", "Rupert", "Sybil", "Trent", "Victor", "Walter", "Zoe"]
last = ["Example", "Sample", "Testperson", "Placeholder", "Dummy"]
doms = ["example.com", "example.org", "example.net"]
rows = ["customer_id,first_name,last_name,email,phone,country,contract_value_eur,account_manager"]
for i in range(1, 201):
    fn = first[(i - 1) % len(first)]
    ln = last[((i - 1) // len(first)) % len(last)]
    rows.append(f"C{i:05d},{fn},{ln},{fn.lower()}.{ln.lower()}{i:03d}@{doms[i % 3]},"
                f"+00 000 {i:04d},XX,{rnd.randrange(5, 500) * 1000},Alex Demo")
customer_csv = "\n".join(rows) + "\n"
w("customer_list_FULL.csv", customer_csv)


# ---------- sensitive: export.zip (deleted later) ----------
contracts = """CONTRACT SUMMARY - HERON customers - INTERNAL ONLY
Top 5 renewals 2027 (values in EUR)
C00017 Olivia Example     495000  renewal 2027-01
C00042 Bob Testperson     471000  renewal 2027-02
C00088 Heidi Dummy        460000  renewal 2027-02
C00123 Carol Example      455000  renewal 2027-03
C00190 Judy Dummy         447000  renewal 2027-03
"""
zp = os.path.join(out, "export.zip")
with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
    for name, data, ts in [("customer_list_FULL.csv", customer_csv, (2026, 11, 17, 17, 52, 0)),
                           ("contracts_summary_2027.txt", contracts, (2026, 11, 17, 17, 55, 0))]:
        zi = zipfile.ZipInfo(name, ts)
        zi.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(zi, data)


# ---------- sensitive: notes.txt (two versions: evening + next-morning edit) ----------
notes_v1 = """todo stick
- copy customer list + export to stick   OK
- send to private mail before Friday -> alex.demo.private@mailbox.test
- delete everything on the stick after sending
- backup link: see readme
"""
w("notes_v1.txt", notes_v1)
w("notes_v2.txt", notes_v1 + "sent 07:48, wiping stick now\n")


# ---------- renamed file: a PDF that will be stored as drivers/usbcore.dll ----------
def make_pdf(lines):
    content = "BT /F1 14 Tf 72 760 Td 18 TL\n" + "".join(
        "(" + l.replace("(", "[").replace(")", "]") + ") '\n" for l in lines) + "ET\n"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        f"<< /Length {len(content)} >>\nstream\n{content}endstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        "<< /Title (Board pay review 2026 - CONFIDENTIAL) /Author (HR Example Unit) "
        "/CreationDate (D:20261112093000Z) >>",
    ]
    b = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(b))
        b += f"{i} 0 obj\n{o}\nendobj\n".encode()
    xref = len(b)
    b += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    b += "".join(f"{o:010d} 00000 n \n" for o in offs).encode()
    b += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return b


w("Board_pay_review_2026.pdf", make_pdf([
    "Board pay review 2026 - CONFIDENTIAL",
    "Prepared by: HR Example Unit (synthetic demo document)",
    "",
    "Role                 Current     Proposed",
    "Director A Example   000,000     000,000",
    "Director B Sample    000,000     000,000",
    "",
    "Distribution: board members only.",
]))

# ---------- ADS content ----------
w("ads_hidden.txt", "backup upload (if mail bounces): https://share.quickdrop.test/u/7Hk2pQ/heron-customers\n")

print("content written to", out)
