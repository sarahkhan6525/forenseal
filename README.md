# Forenseal: Quorum-Attested Post-Quantum Custody Records for Digital Evidence

*Quantum-safe custody for digital evidence.* (Internal code name: `pqcoc`; protocol identifier `PQ-CoC/v1`.)

A working evidence-custody system for a digital forensics laboratory, and the prototype behind the
M.Tech research paper. Every custody event for a piece of digital evidence (seizure, handover,
extraction) is

1. signed by the people involved, with their own **ML-DSA-65** key made in their browser and stored
   there encrypted with their password, and
2. sealed by an attestation committee: any **3 of 4** attestors produce **one standard ML-DSA-44
   signature** together (threshold signing). Two corrupt attestors can seal nothing.

Attestors check every record themselves and never sign two different next steps for the same item,
so a second, fake history cannot be sealed. The committee key can be rotated (old shares are
destroyed), and the log is stamped with **SLH-DSA**, a second, hash-based post-quantum family. A
court verifier checks everything using only the published genesis file.

## What the lab gets

| Feature | Where |
|---|---|
| Evidence intake with type, case/FIR no., seizure place, physical seal no., acquisition tool; file fingerprinted in the browser before upload | New intake |
| Two-person handover: the receiver's browser fingerprints the copy they got; a changed copy cannot be accepted | Handover form |
| Extraction records (tool + version) that keep provenance back to the original | Evidence → Record extraction |
| Evidence tag with a hash barcode (a visual fingerprint unique to the file) | Item page |
| Chain-of-custody timeline with a committee seal on every step | Item page |
| SHA-256, SHA3-256 (sealed) and SHA-1, MD5 (for forms that still ask) | Item page, report |
| Hash lookup: paste any hash, item or case number to find sealed evidence | Dashboard |
| Search and filter the evidence locker by case, type, holder, hash | Evidence locker |
| Access log: who downloaded the file, exported the bundle or printed a report | Item page |
| Printable chain-of-custody report, with the hash details the Section 63(4) BSA certificate asks for | Item page → Custody report |
| Committee dashboard: live status, every attestor's vote and reason, key rotation, archive anchors | Committee |
| Court verifier that needs no account and trusts nothing on the server | Court verifier, or offline script |
| Hidden-data check of seized images (appended data, LSB payloads, chi-square and RS steganalysis, LSB-plane view), with carving into a sealed extracted file | Item → Check for hidden data |
| Marked working copies: an invisible, encrypted custody mark in a copy of an evidence image, released as a sealed record | Item → Issue marked copy |
| Trace a leaked copy back to its sealed release (who issued it, to whom, when, unchanged or edited) | Trace a copy |

## Roles and their workspaces

The first screen asks **"Who are you?"** with one card per role, plus *Attestor operator* (opens that
attestor's console) and *Judge, defence or auditor* (the court verifier, no account). On a brand-new
install only the **Lab administrator** card is open: that person sets up the lab and becomes its only
administrator. After that, everyone else registers or signs in from their own card, and signing in from
the wrong card is refused ("This account is registered as Seizing officer, not Court expert").

Each person sees their own desk after signing in, with their own menu and actions. The server enforces the same rules, so hiding a button is not the only protection.

| Role | Desk | What they see and can do |
|---|---|---|
| Lab administrator | Lab overview | whole-lab figures, committee ring, evidence by type, who holds what, live sealed log; People & keys; committee, key change, anchors |
| Seizing officer | Field desk | "Register seized evidence", my seizures and where each one is now, handovers waiting for the receiver |
| Forensic analyst | Examination desk | incoming evidence, examination queue with Extract / Hand over, extractions I recorded |
| Evidence-room officer | Evidence room | check-in queue, storage register (seal/bag no., received from, Release) |
| Court expert | Court desk | evidence grouped by case with Verify and Report; read-only (cannot register or alter evidence) |

Only officers, analysts and the administrator can register evidence; only analysts and the administrator can record extractions, carve hidden content or issue marked copies; analysts, the administrator and court experts can trace a copy. The sidebar's sun button switches between dark and light themes.

## What you need (macOS)

Install with [Homebrew](https://brew.sh):

```bash
brew install go python@3.12 node
```

Go 1.25 or newer (`go version`), Python 3.10 or newer, Node 18 or newer.

## First-time setup

Open the `pq-coc` folder in VS Code, open a terminal (Terminal → New Terminal) and run:

```bash
bash scripts/setup.sh
```

It builds the Go signer, creates `.venv` with the Python packages, runs the **setup ceremony**
(committee keys + `data/genesis.json`), installs the web packages and adds VS Code tasks. The first
run needs internet and takes a few minutes. To show your lab's name on reports, edit `"lab_name"` in
`data/config.json` after setup and restart.

## Run it

```bash
bash scripts/start.sh
```

Open **http://localhost:5173**. `Ctrl+C` stops everything. After setup, VS Code also offers
**Terminal → Run Task… → Forenseal: …**.

| Process | Address | Role |
|---|---|---|
| 4 Go signers | 127.0.0.1:7100–7103 | each holds one key share, runs the threshold signing rounds |
| 4 attestor nodes | 127.0.0.1:8100–8103 | check records, vote, keep their own log |
| Coordinator API | 127.0.0.1:8000 | backend for the web app |
| Web app (Vite) | localhost:5173 | the user interface |

Logs are in `data/logs/`.

## Demo laboratory (fastest way to show it)

```bash
bash scripts/demo.sh
```

It **erases `data/`** (asks you to type `yes`), sets up a fresh committee, starts everything and fills it
with a realistic laboratory: three cases (FIR 114/2026 fraud, 207/2026 ATM skimming, 033/2026
ransomware), phones, a laptop image, CCTV, an SD card, a memory capture, handovers, extractions, one
refused fork attempt and an archive anchor. Every record is really signed and sealed.

Sign in with any of these; the password for all is **Demo@2026**:

| Username | Person | Role |
|---|---|---|
| meera | Dr. Meera Kulkarni | Lab administrator |
| rajesh, ayesha | Insp. Rajesh Patil, SI Ayesha Shaikh | Seizing officers |
| imran, priya | Dr. Imran Qureshi, Priya Deshmukh | Forensic analysts |
| sunil | Sunil Wankhede | Evidence-room officer |
| anita | Dr. Anita Rao | Court expert |

Good first move: sign in as **priya**, accept the waiting laptop handover, choose
`data/demo-files/TAMPERED_Latitude5420_NVMe.E01` first (refused: fingerprint does not match), then
`data/demo-files/Latitude5420_NVMe.E01` (accepted and sealed). The demo files are synthetic bytes.

Signing keys unlock automatically with the password because the demo stores an encrypted copy of
each key on the server (see Security notes). The same copies are in `data/demo-keys/`.

## Attestor consoles and human approval

Every attestor has its own **operator console**, a password-protected page served by that attestor:
`http://localhost:8100/console` (A0) … `8103` (A3) on the lab computer, or `http://<laptop address>:81xx/console`
when the attestor runs on its own laptop. It also works on a phone. The demo operator password is
**Attestor@2026** (set another with `python -m pqcoc.setup --operator-password …`).

Routine records are checked and sealed automatically. These **sensitive steps** also wait until
t of n operators approve them, each in their own console:

| Step | When it applies |
|---|---|
| Court submission | a handover to a Court expert |
| Release from the evidence room | a handover from an Evidence-room officer |
| Committee key change | Committee → Change committee key |

The people involved see a live panel ("Waiting for the attestors' operators: 2 of 3 approvals"); the
record is sealed the moment the last approval needed arrives. Refusals are recorded with a reason; if too many
operators refuse, the step is refused. Choose the policy at setup with
`--operator-approval court,release,key-change` (default) or `--operator-approval none`.

The demo leaves one court submission waiting (CCTV frames, priya → anita). Open three consoles,
approve, and watch it seal on anita's screen.

## Running on several laptops

The committee works the same on one computer or across several. To show the threshold for real,
move attestors (each with its own key share) to other laptops on the same Wi-Fi:

1. **Lab computer**, with the backend stopped:
   ```bash
   bash scripts/kit.sh 3          # or: bash scripts/kit.sh 2 3
   ```
   This writes `kits/attestor-3.pqkit`, an encrypted file holding attestor 3's key share, its own log
   and its console login, and **deletes that share from the lab computer**. The kit is encrypted
   with the operator password (PBKDF2-SHA256 + AES-256-GCM).
2. **Other laptop**: copy the `pq-coc` folder (without `data/`) and the `.pqkit` file, then once:
   ```bash
   bash scripts/setup-node.sh       # Windows: powershell -ExecutionPolicy Bypass -File scripts\setup-node.ps1
   ```
   (needs Go 1.25+ and Python 3.10+, no Node).
3. **Lab computer**: `bash scripts/start.sh`. It prints this computer's network address, e.g. `192.168.1.10`.
4. **Other laptop**:
   ```bash
   bash scripts/attestor.sh attestor-3.pqkit 192.168.1.10
   # Windows: powershell -ExecutionPolicy Bypass -File scripts\attestor.ps1 attestor-3.pqkit 192.168.1.10
   ```
   It prints its console address. The Committee page on the lab computer now shows A3 as
   **Own laptop** with that laptop's name.

What to show: switch off one laptop and sealing still works (3 of 4); switch off a second and every
record is refused. At a key change the new share is sent to each laptop and deleted from the lab
computer; the old share is destroyed on the laptop.

Notes: allow incoming connections when macOS or Windows asks (ports 8000, 7100–7103, 8100–8103). The
laptops must be on the same network, and a guest or university Wi-Fi that blocks traffic between
devices will not work (use a phone hotspot instead). To bring an attestor back to the lab computer, run step 4 on the lab
computer itself. Traffic between laptops is plain HTTP with a shared committee token; a real deployment
needs mutual TLS (see below).

## Demo script (viva, from an empty install)

Use two browser windows (one normal, one private) so two people are signed in at once.

1. **Register** the first account (becomes lab administrator), e.g. Insp. Alice Rao. Download the key
   backup. In the private window register Dr. Bob Khan (Forensic analyst).
2. **New intake** (Alice): pick a file, watch it being fingerprinted, fill in the case details,
   review, **Sign and submit**. The committee seals it in under a second.
3. **Hand over** (Alice) to Bob, **Sign and release**.
4. **Accept** (Bob): Dashboard → Verify and accept. Choose a *modified copy* first: red
   "Fingerprint does NOT match" with two different hash barcodes. Then the real file → Accept custody.
5. **Verify chain** on the item page, then **Custody report** → Print or save as PDF.
6. **Hash lookup** on the dashboard: paste the file's SHA-256 (or MD5).
7. **Committee** (Alice): take two attestors offline. Try a handover: refused, "2 of 4 approved,
   3 needed". Bring one back: it works with 3 of 4.
8. **Fork attempt**: start two handovers of the same item to two people. After the first is
   accepted, the second is refused by every attestor.
9. **Stamp anchor now**, then **Change committee key**. Verify again: key periods 1 and 2, P4 and P5
   pass; the old share files in `data/keys/period-1/` are gone.
10. **Court verifier** (sign out; no account needed): upload the bundle and a file with one byte
    changed: P0 fails.

Offline check, with no server running:

```bash
bash scripts/verify.sh ~/Downloads/EV-XXXX-custody-bundle.json ~/path/to/evidence.img
```

## Tests

```bash
bash scripts/test.sh
```

43 tests (25 custody and deployment tests, 18 steganography tests) start their own backend (ports 9500+, 9600+, 9700+) and use real signatures:

| Test | Guarantee |
|---|---|
| full flow, derived files, tampered file | P0 file integrity, P3 provenance |
| 2 of 4 attestors cannot seal; 3 of 4 can; refused records can be retried | P1, liveness |
| a vote is locked once the attestor has signed | P3 fork-freedom rule |
| forged signature, back-dated record refused by attestors | P1, P2 |
| fork refused, one after another and simultaneously | P3 |
| signer refuses records its attestor did not approve | compromised-coordinator resistance |
| edited / stripped / hidden records in a bundle | P1–P3 in the verifier |
| anchor, key rotation, old shares deleted | P4, P5 |
| offline CLI verifier | court verification |
| hash lookup (SHA-256, MD5), report, access log, stats | lab features |
| 5 wrong passwords lock sign-in for 5 minutes | login protection |
| court expert cannot register evidence, officer cannot record extractions; encrypted key copy round trip | role permissions |
| nobody can register as a second lab administrator; unknown roles rejected | role permissions |
| attestor moved to "another laptop" with a kit: share gone from the lab computer, wrong kit password rejected | separate machines |
| with A0 offline, records seal only because the moved attestor signs | threshold across machines |
| court submission waits; 2 of 3 operator approvals do not seal, the 3rd does; operators can refuse | human approval |
| key change delivers the new share to the other laptop, deletes the lab copy and the old share | P4 across machines |
| signer refuses calls without the committee token; console login required | network hardening |
| custody mark round trip, wrong key, invisibility (max ±1, < 2 % of samples, PSNR > 55 dB), survives a small retouch, destroyed by JPEG, refuses tiny images | custody marks |
| clean photos stay clean; text, short and encrypted LSB payloads, spread LSB replacement and appended archives are detected and carved exactly | steganalysis |
| marked copy sealed and traced (identical / edited / unrelated), unsigned release not authorised, a marked copy cannot be re-marked, role checks, carving into a sealed item | end to end |

Also checked: full restart keeps everything; an attestor killed mid-work catches up after restart;
a dead signer is skipped; a 512 MB disk image uploads, fingerprints and seals in about 13 s; 12
people submitting at once all seal in about 2 s.

## Steganography

Forenseal uses steganography in two directions, both on evidence images.

**1. Finding hidden data in seized images (steganalysis).** On any item, *Check for hidden data* runs:

| Test | What it finds |
|---|---|
| End-of-image parsing (PNG `IEND`, JPEG `EOI`, BMP size) | files appended after the picture (`copy /b photo.jpg+secret.zip`), recognised as ZIP, RAR, 7z, PDF, JPEG, PNG, SQLite, text |
| Payload probe | a 32-bit length header or plain text decoded straight from the least-significant bits |
| RS analysis by band (Fridrich, Goljan and Du, 2001) | LSB replacement written from the first pixel on, and roughly how many bytes |
| RS analysis, whole image | LSB replacement spread over the image |
| Chi-square attack (Westfeld and Pfitzmann, 1999) | sequential embedding of random-looking (encrypted or compressed) data |
| LSB-plane picture | the visual attack: hidden data shows as a striped band |

If something is found, the holder can press *Record … as extracted file*: Forenseal carves the hidden
content out and it becomes a new item, signed by the analyst and sealed by the committee, with the tool
"Forenseal hidden-data carver 1.0" and a provenance link to the seized image. JPEG-domain tools
(JSteg, F5, OutGuess) are not covered; the check says so for lossy images.

**2. Marked working copies (custody marks).** *Issue marked copy* (analyst or administrator, holder of
an image item) makes a PNG copy that carries an invisible custody mark: release number, source item,
issuer, recipient, time. The mark is encrypted with AES-256-GCM, written by LSB matching (±1) at
pseudo-random positions chosen with the lab's secret key (at most 2 % of samples, every bit 3 times), so it
cannot be read, found or forged without that key and the picture changes by at most 1 level in a few
samples. The copy is a new item recorded as a sealed DERIVE record, so its exact hash is in the log; the
original evidence is not changed. *Trace a copy* reads the mark from any file and shows the sealed
release, whether the file is bit-for-bit the issued copy or was edited afterwards, and refuses to
vouch for a mark whose release was never signed. Re-saving as JPEG, resizing or screenshots destroy the mark
(this is a fragile mark, not a robust watermark).

The lab secret is `data/stego.key` (created on first start, never sent anywhere). Back it up with the
data folder: without it, existing marks cannot be read.

**Demo helper** (makes suspect files for the viva; runs on local files only):

```bash
cd backend && source ../.venv/bin/activate
python -m pqcoc.stegotool hide   ~/Desktop/photo.jpg ~/Desktop/note.txt ~/Desktop/wallpaper.png
python -m pqcoc.stegotool append ~/Desktop/photo.jpg ~/Desktop/plans.zip ~/Desktop/holiday.jpg
python -m pqcoc.stegotool check  ~/Desktop/wallpaper.png
python -m pqcoc.stegotool reveal ~/Desktop/wallpaper.png ~/Desktop/found.txt
```

A hidden file of 20–40 KB makes the striped band in the LSB picture easy to see.

**Real NIST test images.** `bash scripts/get-nist-images.sh` downloads all 31 test files of NIST's
CFReDS File Carving set into `test-images/nist/`: `images/` (PNG, TIFF, GIF, BMP, PCX, JPEG), `videos/`
(MP4, AVI, MOV, FLV, MPG, WMV), `documents/` (PDF, XLSX, DOCX, PPTX), `audio/` and `archives/`;
`--rhino` also fetches the DFRWS 2005 *Rhino Hunt* USB image, whose MD5 NIST publishes, so you can show
the MD5 on the Forenseal item page matching NIST's value. `bash scripts/bench-stego.sh` then measures,
on those images: false alarms, detection and byte-exact recovery for four hiding methods, and custody-mark
cost and invisibility (embed/read time, largest change, share of samples changed, PSNR, JPEG fragility).
Results: `bench-results/stego/STEGO-RESULTS.md`. These numbers are for the viva, not the journal paper.

## Formal verification (Tamarin)

```bash
bash formal/run_proofs.sh       # needs tamarin-prover (macOS: brew install tamarin-prover/tap/tamarin-prover)
```

`formal/forenseal.spthy` models the protocol with an adversary that controls the
coordinator and the network, breaks into one attestor per key period and may steal
handler keys. Tamarin proves all 9 lemmas in about 50 s: threshold unforgeability (P1),
two-person handover consent (P2), fork-freedom (P3) and key-period isolation with share
erasure (P4a-c). Three weakened variants (two compromised attestors, no vote lock, no
sender check) each yield the expected attack, so the proofs are not vacuous. Details,
the mapping to the code and what is not covered: `formal/README.md`.

## Benchmarks (for the paper)

```bash
bash scripts/bench.sh            # about 20-40 minutes; --quick for a short run
```

Runs every benchmark on this computer and writes `bench-results/`: CSV files, `RESULTS.md`
(paper-ready tables with findings and limitations) and figures as PDF and PNG in
`bench-results/figures/`. Close other heavy apps and keep the laptop plugged in.

| Script | Measures |
|---|---|
| `bench/b1_primitives.py` | ML-DSA-44/65, SLH-DSA, ECDSA and Ed25519 timings and sizes; hashing speed; threshold seal vs. t separate signatures |
| `bench/b2_threshold.py` | threshold signing for 2-of-3 … 5-of-6, messages and traffic, emulated network delay |
| `bench/b3_system.py` | full-system sealing with a time breakdown, file sizes up to 500 MB, concurrent users, bundle size and court verification vs. chain length, failure cases |
| `bench/plots.py`, `bench/report.py` | figures and `RESULTS.md` |

The results already in `bench-results/` came from a 2-CPU cloud machine with every party on it;
rerun on your own laptop before quoting numbers.

## Security notes

- Private signing keys never leave the browser. They are stored encrypted (PBKDF2-SHA256, 310,000
  rounds, AES-256-GCM) with the account password; the key backup file is encrypted the same way.
- Optional encrypted key copy on the server (a checkbox at registration, on by default in the demo):
  the server stores only the encrypted blob, so it can unlock a key in a new browser after sign-in.
  The server never sees the password-derived key, but anyone who steals the database can try to
  guess weak passwords offline, so a real lab should require strong passwords or turn this off.
- The browser checks that the bytes it signs are exactly the record shown on screen.
- Sessions expire after 12 hours; 5 wrong passwords lock sign-in for 5 minutes.
- The coordinator is not trusted: attestors re-check every rule, signers only sign what their own
  attestor approved, and the court verifier trusts only the genesis file.

## Before using it in a real laboratory

This is a tested prototype. A production deployment would also need:

- each attestor and signer on its own machine, run by a different office (supported: see "Running on
  several laptops"), with mutual TLS and a separate token per attestor instead of the shared one;
- a dealer-free key setup (distributed key generation): today the lab computer creates the shares and
  hands them out;
- HTTPS in front of the coordinator (set `PQCOC_HOST=0.0.0.0` only behind a TLS proxy), backups of
  `data/`, and full-disk encryption on the evidence store;
- an independent security review of the threshold library (`mldsatss` is an academic prototype,
  max 6 parties, trusted-dealer key setup) and of this code;
- integration with the lab's case-management system and identity provider.

## Project layout

```
pq-coc/
  signer/          Go: threshold ML-DSA-44 signing service (wraps mldsatss)
  backend/pqcoc/
    rules.py       protocol rules shared by attestors and verifier
    attestor.py    attestor node (votes, vote locking, own log, anchors, operator approval)
    console_page.py  the attestor operator console (one page, no build step)
    kit.py         move an attestor and its share to another laptop (encrypted kit)
    node.py        run one attestor on its own laptop
    committee.py   check → threshold sign → commit
    coordinator.py API for the web app
    verify.py      court verifier (verify_cli.py = offline command)
    bundle.py      custody bundle export with Merkle proofs
    merkle.py      Merkle trees and inclusion proofs
    pqsig.py       ML-DSA-65 / ML-DSA-44 / SLH-DSA with context strings
    canonical.py   canonical JSON and fingerprints
    setup.py       setup ceremony;  run_all.py  starts everything
  backend/tests/   end-to-end tests
  web/src/         React app; lib/keys.ts signs in the browser
  scripts/         setup, start, test, verify, demo, kit, setup-node, attestor (+ .ps1 for Windows)
  vscode-settings/ VS Code tasks, copied to .vscode/ by setup.sh
  data/            created at setup: keys, genesis, databases, files, logs (not in git)
  kits/, nodes/    attestor kits made here / attestors unpacked on this laptop (not in git)
```

## Cryptography used

| Purpose | Algorithm | Library |
|---|---|---|
| Handler signatures | ML-DSA-65 (FIPS 204) | @noble/post-quantum (browser), pqcrypto (Python) |
| Committee seal | ML-DSA-44, 3-of-4 threshold | KarpelesLab/tss-lib `mldsatss` (Go) |
| Archive anchors | SLH-DSA-SHA2-128s (FIPS 205) | pqcrypto |
| Fingerprints | SHA3-256 and SHA-256 (MD5 / SHA-1 shown for legal forms only) | hashlib, @noble/hashes |
| Key storage in browser | PBKDF2-SHA256 + AES-256-GCM | WebCrypto |
| Custody marks | AES-256-GCM payload, HMAC-SHA256 key derivation, BLAKE2b keyed position stream, LSB matching | cryptography, numpy, Pillow |

## Known limitations (state these in the paper)

- `mldsatss` is an academic prototype without independent review; at most 6 parties; trusted dealer.
- The demo deployment runs all attestors on one computer.
- Anchor renewal with a newer algorithm is designed but not implemented yet.
- The Section 63(4) section of the report only pre-fills hash values; it does not replace the
  certificate and is not legal advice.

## Troubleshooting

- **`go: ... requires go >= 1.25`**: `brew upgrade go`.
- **"Cannot reach the backend"**: the backend is not running; use `start.sh`.
- **"Unlock your signing key"**: enter your password. In a new browser, load your key backup file.
- **Start again from zero**: `bash scripts/setup.sh --reset` (deletes all records and keys).
- **Port already in use**: stop the other copy (`Ctrl+C`), or check `lsof -i :8000`.
