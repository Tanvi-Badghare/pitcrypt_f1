PitCrypt-F1: A Zero-Trust Telemetry Pipeline

Result: a Python prototype that signs, encrypts, relays and validates Formula 1 telemetry, and rejects tampered, replayed and forged packets. It passes 438 automated tests and processes a packet in about 0.44 ms on average (five runs of 2,000 packets each, run means 0.428 to 0.458 ms).

Python · applied cryptography · motorsport telemetry · tested on Windows 11 (64-bit), Python 3.13.14

1. Problem

Engineers make time-sensitive decisions from telemetry. If that data is altered, duplicated or sent by an unauthorised source, a perfectly correct analysis tool still produces wrong conclusions.

Most telemetry projects ask what the data says about performance. PitCrypt-F1 asks a different question: can the data be trusted at all, and what does protecting it cost in latency?

2. Architecture

PitCrypt-F1 architecture: car producer, relay node and validator, separated by trust boundaries

The pipeline replays historical 2025 FastF1 telemetry (5 constructors, 13 circuits) through three stages. Each stage is its own trust domain, and each hop uses its own session key.

Car producer turns telemetry samples into packets, signs them with Ed25519 and encrypts them with ChaCha20-Poly1305.
Relay decrypts the packets, runs integrity and anomaly checks, and re-encrypts them under a second session key. It can read the telemetry but never holds the producer's private signing key.
Validator decrypts, then verifies the producer's signature, the sequence numbers, header-versus-metadata consistency and a hash-based commitment. It accepts, rejects or flags each packet and writes an audit record.

A Streamlit dashboard shows the telemetry, the cryptographic operations, detected threats and the audit log.

3. Threat model

The attacker can intercept, modify, duplicate or inject packets anywhere in the simulated pipeline.

Attacker position	Attack	Defence
Car-to-relay channel	Modify encrypted telemetry	ChaCha20-Poly1305 authentication
Relay-to-validator channel	Modify forwarded ciphertext	Authenticated decryption at the validator
Compromised forwarding path	Modify signed telemetry	Ed25519 signature verification
Communication channel	Replay previously accepted packets	Sequence checker
Packet injection point	Submit forged telemetry	Producer signature verification
Packet metadata boundary	Manipulate outer sequence metadata	Header and metadata consistency check
Unauthorised access point	Attempt restricted operations	IAM and role-based access control
Telemetry processing stage	Inject abnormal sensor values	Statistical anomaly filter

What it does not stop: an authorised producer whose signing key is compromised can send cryptographically valid but false telemetry. A signature proves where a packet came from, not that its contents are true. The statistical anomaly filter is the only defence here, and it cannot catch every plausible lie.

4. Design decisions
Ed25519 signatures instead of HMAC only

An HMAC key is shared, so anyone who can verify a packet can also forge one. With Ed25519 the validator checks packets using the producer's public key and never holds the key that could forge them. That separates the authority to produce telemetry from the authority to verify it, which matters when a relay sits in the middle.

Cost: a 64-byte signature per packet, and verification is the slowest stage (see Results).

ChaCha20-Poly1305 instead of encryption alone

Encryption alone does not detect changed ciphertext. ChaCha20-Poly1305 encrypts and authenticates in one step, so modified ciphertext or associated data fails authentication. It is also fast in pure software.

Separate session keys per hop instead of one pipeline-wide key

One shared key means one compromise exposes every leg. X25519 key agreement and HKDF-SHA256 derive a separate key for car-to-relay and relay-to-validator. The prototype includes key rotation, demonstrated in the dashboard with a 300-second window. Key provisioning and hardware-backed key storage are out of scope.

Sequence numbers instead of timestamps alone

Timestamp-only replay checks need synchronised clocks and let duplicates through inside the accepted window. The validator tracks sequence progression, and it also compares the sequence number in the binary header with the outer packet metadata, so inconsistent metadata cannot pass silently.

Cost: strict progression drops legitimate packets that arrive out of order. A lossy network would need a sliding window.

5. Packet format

Each packet has a fixed-size header and a variable-length payload.

Component	Size	Purpose
Binary header	64 bytes	Protocol, identity and sequence metadata
Telemetry payload	Variable	Serialised vehicle measurements
Ed25519 signature	64 bytes	Producer authentication
ChaCha20-Poly1305 nonce	12 bytes	Encryption nonce
Poly1305 authentication tag	16 bytes	Ciphertext authentication
SHA-256 digest	32 bytes	Hash-based integrity check

The payload is encrypted in transit and the header is protected as authenticated associated data.

The commitment check is a hash-based consistency check. It is not a zero-knowledge proof. A separate Rust module explores Pedersen commitments and Bulletproofs, but it is not integrated into the pipeline.

6. Results
Test environment
Parameter	Value
Operating system	Windows 11, 64-bit
Python	3.13.14
Machine	AMD Ryzen 7 5700U (8 cores, 16 threads), 15.3 GB RAM
Dataset	Historical 2025 FastF1 telemetry, 5 constructors, 13 circuits
Latency workload	5 runs of 2,000 packets (100 warm-up each), Bahrain, real cached telemetry, 0 failed packets
Correctness and latency
Metric	Result
Automated tests passed	438
Test failures	0
Test runtime	641.79 s (10 min 41 s)
Mean end-to-end latency (mean of five run means)	0.445 ms (runs: 0.428 to 0.458 ms)
p95 latency (per run)	0.47 to 0.66 ms
p99 latency (per run)	0.58 to 0.82 ms
Maximum latency (per run)	0.79 to 1.29 ms

These figures describe the pure-Python reference benchmark, not the full Streamlit application or a physically distributed network.

Mean latency per pipeline stage: signature verification is the largest at 0.258 ms

Signature verification is the largest single stage at 0.258 ms, 58% of the mean. The seven stage means (averaged over the five runs) add up to the 0.444 ms end-to-end mean. This shows where to look first, but I have not profiled under concurrent load, so I am not calling it the system-wide bottleneck.

Repeatability and throughput

The latency figures are five separate runs of 2,000 packets, so the spread between runs is visible: run means 0.452, 0.458, 0.428, 0.444 and 0.441 ms. The first two runs had higher p95 values (0.64 and 0.66 ms against about 0.5 ms), so some run-to-run noise comes from the laptop rather than the pipeline. An earlier set of runs on the same machine gave 0.67 to 0.72 ms, so absolute latency moves with machine state and should be read as a range, not a fixed property. Each run used cached real telemetry with a fixed generator seed (42), and no packets failed.

The ten-car throughput benchmark (ProcessPoolExecutor, 30 s per scenario) is not reported here yet, because the earlier runs fell back to synthetic telemetry and one ran out of memory.

Security validation

The 438 tests cover ciphertext tampering, header modification, invalid signatures and inconsistent sequence metadata. The dashboard also runs interactive attack demonstrations that show accepted and rejected packets, threat counters and the validator's audit records.

7. Limitations
This is a locally simulated research prototype, not a production Formula 1 security system.
It does not establish real network latency, resistance to every attack, secure hardware key storage or reliability under race conditions.
Historical telemetry cannot reproduce live sensors or trackside radio links.
The relay reads plaintext by design. A compromised relay can read telemetry and drop or delay packets, though it cannot forge signed data.
Statistical anomaly detection cannot separate every malicious value from legitimate vehicle behaviour.
Passing tests shows correctness for the tested scenarios. It is not a formal security guarantee.
8. Reproduce it

Clone the repository, then create and activate a clean environment:

powershell
python -m venv f1env
.\f1env\Scripts\Activate.ps1
python -m pip install -r requirements.txt

Run the tests (expect 438 passed, about 10.7 minutes on my machine; the pytest flags below skip saved-output folders that otherwise break collection):

bash
python -m pytest -q -p no:doctest --ignore=report_results --ignore=scripts

Point FastF1 at the project's cache so the benchmark uses real telemetry (without it the benchmark falls back to synthetic data), then run the latency benchmark and the ten-car throughput benchmark:

powershell
$env:FASTF1_CACHE = (Resolve-Path cache).Path
python benchmarks/benchmark_latency.py --iterations 2000 --warmup 100 --circuit "Bahrain International Circuit"
python benchmarks/benchmark_throughput.py --cars 10 --duration 30 --circuit "Bahrain International Circuit"

Run the attack simulations and launch the dashboard:

bash
python simulations/tampering_sim.py
python simulations/replay_attack_sim.py
streamlit run dashboard/app.py

Results depend on hardware, dependency versions and cached telemetry.

9. What I would do next
Realistic network testing: Run the producer, relay and validator as independent network services to evaluate latency, packet loss, jitter and recovery under realistic communication conditions.

Performance optimisation: Profile signature verification under concurrent workloads, investigate safe optimisation opportunities, and complete integration of the Rust cryptographic module.

Security hardening: Introduce a sliding replay window for out-of-order packets, persist replay state across restarts, strengthen key management, and expand adversarial testing before pursuing an independent security review.