# Single-host quickstart

This page describes how we stood up the code interpreter with the blue-team sandbox image, plus a LibreChat
v0.8.9 that uses it, and ran the demos in `demo/`. Two example files go with it:

- [`docker-compose.example.yml`](docker-compose.example.yml): the code-interpreter services (plain Docker Compose,
  one host, the sandbox runner gets `/dev/kvm` directly).
- [`librechat-compose.example.yml`](librechat-compose.example.yml): LibreChat v0.8.9 with two startup patches so
  that forensic files reach the sandbox.

For a Docker Swarm deployment see [`docker-stack.example.yml`](docker-stack.example.yml) instead.

What we tested: the code-interpreter stack ran on one x86_64 Linux host with real KVM, and LibreChat ran in Docker
on a second machine that reached the code API through an SSH port forward. The two example files put both on one
host and connect them through a shared Docker network; that exact layout was not run. Where something else was
not verified, this page says so.

## What you need

- An x86_64 Linux host. The image is linux/amd64.
- `/dev/kvm` on that host. User code runs in a microVM. Check with `ls -l /dev/kvm`. On a cloud virtual machine
  this needs an instance type that offers nested virtualisation, with that feature enabled; many instance types do
  not have it.
- Docker Engine with the Compose plugin and buildx, git, and about 60 GB of free disk for the build.
- Outbound HTTPS during the build (Debian mirrors, GitHub and the sources listed at the top of
  `blueteam/install-tools.sh`). At run time the sandbox has no network.
- An OpenAI-compatible chat completions endpoint with a model that handles tool calls well, and its API key.
- OpenSSL 3 for the key commands below.

Our build host had 16 vCPUs and 64 GiB of RAM. The example gives the microVM 48 GiB (`LAUNCHER_RAM_MIB`); lower it
on a smaller host, and lower `SANDBOX_RUN_MEMORY_LIMIT` with it.

## Build the image

```bash
git clone https://github.com/cln-io/LibrechatCoderunnerBlueteam.git sandbox
cd sandbox
./build.sh demo1
```

`demo1` is the tag suffix; pick your own and never reuse one. Our successful build took about 17 minutes on 16 vCPUs, partly from cache after two failed attempts (see
Troubleshooting); a first build from scratch takes longer (the main README says 45 to 60 minutes). It runs
the jail test (all checks must PASS), leaves the image
`librechat-ai/code-interpreter-sandbox-runner:sha-c7bf37d-demo1` in the local Docker image store and writes
`out/<image>.tar.gz`. To use the image on another host, copy the tarball and run `docker load < out/<file>.tar.gz`
there.

Do not clone into a directory that other tooling backs up or pushes automatically; the build tree is large.

## Generate the keys and secrets

There are two key pairs. Both are Ed25519.

### LibreChat to code API (JWT)

LibreChat signs a short-lived JWT for every code call; the code API checks it against a JWKS. These are the
commands we used:

```bash
umask 077
openssl genpkey -algorithm ed25519 -out jwt_ed25519.pem

# Public half as a JWKS document (the raw 32-byte key, base64url without padding)
X=$(openssl pkey -in jwt_ed25519.pem -pubout -outform DER | tail -c 32 | base64 | tr '+/' '-_' | tr -d '=')
echo "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"$X\",\"kid\":\"codeapi-1\",\"alg\":\"EdDSA\",\"use\":\"sig\"}]}" > jwks.json

# Private half for LibreChat: base64 of the whole PEM file, one line
base64 < jwt_ed25519.pem | tr -d '\n'; echo
```

| Value | Variable | Side |
|---|---|---|
| contents of `jwks.json` (one line, in single quotes in YAML) | `CODEAPI_JWT_JWKS_JSON` | code API (`api`) |
| base64 of `jwt_ed25519.pem` | `CODEAPI_JWT_PRIVATE_KEY_BASE64` | LibreChat |
| the `kid` from `jwks.json` (`codeapi-1` above) | `CODEAPI_JWT_KID` | LibreChat |

The other JWT settings must match on both sides: issuer `librechat`, audience `codeapi`, algorithm `EdDSA`,
single tenant id `legacy` (`CODEAPI_JWT_ISSUER`, `CODEAPI_JWT_AUDIENCE`, `CODEAPI_JWT_ALLOWED_ALGS` on the api and
`CODEAPI_JWT_ALGORITHM` in LibreChat, `CODEAPI_JWT_SINGLE_TENANT_ID`). Both example files already have these values.

If you rotate the key, give it a new `kid` and update both sides.

### Execution manifest

The service worker signs a manifest for each execution; the sandbox runner checks it.

```bash
umask 077
openssl genpkey -algorithm ed25519 -out manifest.pem
openssl pkey -in manifest.pem -outform DER | base64 | tr -d '\n'; echo           # private
openssl pkey -in manifest.pem -pubout -outform DER | base64 | tr -d '\n'; echo   # public
```

| Value | Variable | Service |
|---|---|---|
| private (base64 DER) | `CODEAPI_EXECUTION_MANIFEST_PRIVATE_KEY` | `service-worker` |
| public (base64 DER) | `SANDBOX_EXECUTION_MANIFEST_PUBLIC_KEY` | `sandbox-runner` |

### Other secrets

We generated them with `openssl rand`:

```bash
openssl rand -hex 24   # REDIS_PASSWORD (also in the valkey --requirepass), CODEAPI_INTERNAL_SERVICE_TOKEN, MINIO_ROOT_PASSWORD
openssl rand -hex 32   # CODEAPI_BRIDGE_TOKEN, CODEAPI_EGRESS_GRANT_SECRET
```

Each value must be the same everywhere it appears in `docker-compose.example.yml`. The internal token is on five
services and the bridge token on two. `MINIO_SECRET_KEY` on `file_server` equals `MINIO_ROOT_PASSWORD`.

LibreChat needs its own `CREDS_KEY`, `CREDS_IV`, `JWT_SECRET` and `JWT_REFRESH_SECRET`; see LibreChat's
`.env.example` for their formats.

Keep the key files and the filled-in compose files out of any repository.

## Start the code-interpreter stack

1. Copy `docker-compose.example.yml`, replace every `CHANGE_ME` and set the sandbox image tag
   (`sha-c7bf37d-<suffix>`).
2. Start it:

```bash
docker compose -f docker-compose.example.yml up -d
docker compose -f docker-compose.example.yml ps
docker compose -f docker-compose.example.yml logs sandbox-runner | grep -E "Booting microVM|seccomp|tmpfs"
curl -s http://127.0.0.1:3112/v1/health; echo
```

`sandbox-runner` and `egress_gateway` should report healthy. In our run the runner log showed
`Booting microVM: vcpus=4 ram=49152MiB`, `VMM seccomp filter applied` and `Mounted tmpfs (16g) on /tmp`. The health
endpoint answered OK.

The egress gateway patches its own source at startup; if a `sed` no longer applies, its `grep` check fails and
the container exits instead of running unpatched.

## LibreChat

### Settings so that uploads reach the sandbox

A stock LibreChat v0.8.9 did not get our forensic files into the sandbox. Four changes were needed. The first and
the fourth are the startup patches in `librechat-compose.example.yml`; the second and third are in
`librechat.yaml`.

| Change | Where | Symptom without it |
|---|---|---|
| 1. Browser file-type table: add `.pcap`, `.pcapng`, `.cap`, `.evtx`, `.7z`, `.img`, `.dd`, `.raw`, `.e01`, `.mem`, `.dmp`, `.bin`, `.exe`, `.dll` (as `application/octet-stream`) and `.gz` (as `application/gzip`) | startup patch of the client bundle | The browser refuses the file: `Unable to determine file type for: incident.pcap` |
| 2. `supportedMimeTypes: [".*"]` for agents | `librechat.yaml`, `fileConfig` | The server refuses the upload: `Unsupported file type: application/octet-stream` |
| 3. `legacyFileUploadUX: true`, then upload with "Upload to Code Environment" | `librechat.yaml`, `fileConfig.endpoints.agents` | A normal attachment uploads, but the sandbox never gets it. The LibreChat log shows `_injected_files=0 — sandbox will see no input files`, and the model only finds its own `/mnt/data/script.sh` |
| 4. Code-interpreter MIME allowlist: add `application/octet-stream` and gzip | startup patch of the client bundle and the server's data-provider build | "Upload to Code Environment" fails with HTTP 500. The real cause is `Files of type application/octet-stream cannot be read by the code interpreter` (see Troubleshooting) |

Setting `defaultLLMDeliveryPath` (we tried `fallback: none`) did not fix change 3's symptom in our run; only the
upload chooser did.

After the patched container starts, the browser may still run the old bundle from its service-worker cache.
Clear the site data for the LibreChat origin (or unregister the service worker) and reload.

### librechat.yaml

Put this next to `librechat-compose.example.yml`. Replace the endpoint URL and the model name with yours. The
key comes from `MODEL_API_KEY` in the compose file.

```yaml
version: 1.3.19
cache: true
endpoints:
  custom:
    - name: "MyModels"
      apiKey: "${MODEL_API_KEY}"
      baseURL: "https://llm.example.com/v1"
      models:
        default: ["your-model-name"]
        fetch: false
      titleConvo: true
      titleModel: "your-model-name"
fileConfig:
  serverFileSizeLimit: 512
  endpoints:
    agents:
      fileLimit: 20
      fileSizeLimit: 512
      totalSizeLimit: 1024
      supportedMimeTypes: [".*"]
      legacyFileUploadUX: true
    default:
      supportedMimeTypes: [".*"]
```

The sizes are in MB. Our largest upload was 1.6 MB; we did not test files near these limits, and the code API has
its own limits (the README's Deploy table).

### Environment variables for the code API

These are set in `librechat-compose.example.yml`:

| Variable | Value |
|---|---|
| `LIBRECHAT_CODE_BASEURL` | URL of the code API including `/v1`, for example `http://api:3112/v1` |
| `CODEAPI_AUTH_PROVIDER` | `librechat-jwt` |
| `CODEAPI_JWT_ALGORITHM` | `EdDSA` |
| `CODEAPI_JWT_KID` | the `kid` in the api's JWKS |
| `CODEAPI_JWT_PRIVATE_KEY_BASE64` | base64 of the private key PEM |
| `CODEAPI_JWT_ISSUER` / `CODEAPI_JWT_AUDIENCE` | `librechat` / `codeapi` |
| `CODEAPI_JWT_TTL_SECONDS` | `300` |
| `CODEAPI_JWT_SINGLE_TENANT_ID` | `legacy` |

`ENDPOINTS: agents,custom` limits the UI to agents and your custom endpoint.

### Start LibreChat

```bash
docker compose -f librechat-compose.example.yml up -d
docker compose -f librechat-compose.example.yml logs librechat | grep -E "Server listening|patch failed"
```

The second command should show `Server listening` and no `patch failed`. Open http://localhost:3080, register a
local account, then set `ALLOW_REGISTRATION` to `"false"` and recreate the container if others can reach the page.

## Create the agent and attach the skill

1. Package the skill (from the repository root):

```bash
mkdir -p /tmp/skill/blueteam-sandbox && cp blueteam/skill/SKILL.md /tmp/skill/blueteam-sandbox/
(cd /tmp/skill && zip -r blueteam-sandbox.zip blueteam-sandbox)
```

2. In LibreChat, upload `blueteam-sandbox.zip` as a skill.
3. Open the agent builder and create an agent:
   - provider: your custom endpoint, model: your model;
   - instructions, for example: "You are a blue-team / DFIR analyst. Analyse the files the user uploads with the
     tools in the code sandbox (follow the blueteam-sandbox skill). Base every finding on tool output you actually
     ran, and end with a short summary of findings and recommended next steps.";
   - Tools: add Run Code;
   - Skills: choose Selected and pick `blueteam-sandbox`.
4. Check the model parameters. With a custom endpoint the builder showed a context window of only about 29k
   tokens for our model, so we set the maximum context tokens to 200000 and the maximum output tokens to 16000.
   Use your model's real limits.

## Check that it works

1. Open a new chat with the agent and send: "Run blueteam-tools in the sandbox and give me a short overview of
   what tools are available." The tool call should show `blueteam-tools` output (sections such as
   "PCAP / network"). This proves the JWT, the code API and the microVM work. It does not test uploads.
2. Run a demo. Open a new chat, then choose attach (the + button) → More upload options → Upload to Code
   Environment. Upload `demo/01-network-intrusion-pcap/files/incident.pcap` and send
   "Workstation looks hacked. What happened? Timeline, IOCs, next steps." The first tool call should list
   `/mnt/data/incident.pcap`. Compare the answer with the demo's README.

## Troubleshooting

These are the errors we hit, with their causes.

**Build: `SHA256 MISMATCH for https://download.ericzimmermanstools.com/net10/LECmd.zip`.** The vendor republishes
these zips at the same unversioned URL. The pins for the 2026-12-14 release are in the repository now; if it
happens again, check the new file and update its hash in `blueteam/install-tools.sh`.

**Build: `curl: (35) Recv failure: Connection reset by peer` while fetching reference data.** A transient network
error. Plain `curl --retry` does not retry it; the install script now uses `--retry-all-errors`. Run the build
again.

**`quay.io/minio/minio` pull fails with 401.** Upstream's compose names this image, and we could not pull it. The
example uses `chainguard/minio:latest`, which worked with the same `minio server` and `mc` commands.

**Browser: `Unable to determine file type for: <file>`.** The client bundle patch (change 1) is missing, or the
browser still has the old bundle cached. Check the LibreChat log for `client patch failed`, then clear the site
data and reload.

**Browser shows `Invalid or unexpected token` after patching.** A bundle edit produced invalid JavaScript. We
caused this with an unquoted `7z:` key; it must be `'7z':`.

**Server: `Unsupported file type: application/octet-stream`.** `supportedMimeTypes: [".*"]` is missing for the
agents endpoint (change 2).

**The model says the file is not there, and the LibreChat log shows `[code-env:inject] tool=bash_tool
_injected_files=0 — sandbox will see no input files`.** The file was attached to the message but not sent to the
code environment. Upload it with "Upload to Code Environment" (change 3).

**"Upload to Code Environment" fails with HTTP 500, and the log only says `[/files] Error processing file`.**
In our case the cause was `Files of type application/octet-stream cannot be read by the code interpreter`
(change 4). LibreChat v0.8.9 does not log the error text here. We found it by temporarily adding the error stack
to the `logger.error('[/files] Error processing file:' ...)` line in `/app/api/server/routes/files/files.js`
inside the container. That edit is lost when the container is recreated.

**LibreChat exits with `client patch failed` or `mime patch failed: <file>`.** The image is not v0.8.9, or its
bundle changed. Find the files that contain `zip:` + `application/zip` and `x-zip-compressed|typescript|sql`
inside the image, then adapt the file names in the startup command.

## Not covered or not verified

- One host running both compose files on the shared network (`code-interpreter_default`), as the example files are
  written. We ran LibreChat on a separate machine.
- Uploads larger than a few MB, and many uploads in one chat, with this LibreChat configuration.
- TLS, real user accounts or SSO, backups. The examples bind only to 127.0.0.1 and are meant for a single
  trusted user.
- LibreChat versions other than v0.8.9.

Why each of these overrides exists is explained in the [blog post](https://cln.io/blog/building-a-blue-team-code-sandbox-for-librechat-on-self-hosted-models/) under "Running it: the overrides".
