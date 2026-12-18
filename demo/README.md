# Blueteam: 5 demos

Upload the file(s) from `files/` into a NEW chat with the Blueteam agent and paste the prompt. Each folder's
README has the answer key ("a good answer contains") so you can judge the result, plus a follow-up prompt.
Everything is synthetic: documentation IP ranges, `.test` domains, fake people. No malware, nothing executable.
All five were run once in the real sandbox (image built from this repository, one model). 01, 02, 05 and 06
came out right from the prompt below; 07 needs the full prompt that names the reference data. Screenshots are in
`screenshots/`. Try each once on your own model before showing it.

| # | Demo | Upload | Prompt |
|---|---|---|---|
| 01 | Network intrusion from a packet capture | `01-network-intrusion-pcap/files/incident.pcap` (1.6 MB) | Here is a packet capture from our office network; we think one workstation is compromised. What happened? Give me a timeline, the indicators and what to do next. |
| 02 | Obfuscated script, peeled without running it | `02-obfuscated-script/files/Invoice_Viewer.js` (5 KB) | A user received this in a zip attachment. Don't run it. Deobfuscate it and tell me what it would do, with the IOCs. |
| 05 | Deleted evidence on a USB stick image | `05-disk-image-deleted-files/files/usb_stick.img.gz` (166 KB) | This is an image of a USB stick from an insider investigation. Recover anything deleted, show me a timeline and tell me what the user did. |
| 06 | Web server hack in ~94k log lines | `06-web-server-compromise-logs/files/webserver_logs.zip` (1 MB) | These are logs from a web server we think was hacked. Find out how they got in, what they did, and when. Give me a timeline and IOCs. |
| 07 | Offline threat intel: what is really urgent | all 3 files in `07-threat-intel-enrichment/files/` | Here is a vulnerability scan export and an EDR alert. Using your offline threat intel, tell me what is actually urgent and why, which ATT&CK techniques are in play, and rank the top 5 fixes. State the date of your reference data. |

Rebuild any demo with its `src/build.sh` (Docker).

The five cases, with screenshots of each run and what the model got right and wrong, are written up in the
[blog post](https://cln.io/blog/building-a-blue-team-code-sandbox-for-librechat-on-self-hosted-models/).
