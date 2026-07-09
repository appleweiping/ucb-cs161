# HW7 — Firewalls, Intrusion Detection, DoS, and Anonymity

## Q1. Firewalls: placement and policy

- **Stateless packet filter** — matches 5-tuples independently; cheap, but can't tell a
  legitimate reply from a crafted packet.
- **Stateful firewall** — tracks connection state (e.g. only allow inbound packets on an
  established outbound flow).
- **Application-layer proxy** — terminates and inspects the protocol (HTTP, DNS).

Policy: **default-deny** inbound, allow-list required services. A DMZ isolates
internet-facing servers from the internal network so one compromised host can't pivot.
Firewalls enforce reachability, not authenticity — they complement end-to-end crypto.

## Q2. Intrusion detection: signature vs anomaly

- **Signature/misuse IDS** (Snort): matches known-bad patterns. Low false positives, but
  blind to novel attacks and evadable by obfuscation/fragmentation.
- **Anomaly IDS:** models "normal" and flags deviations. Can catch zero-days, but high
  false-positive rate and trainable-around.

### Base-rate fallacy (the quantitative point)

With attack prevalence `p = 10⁻⁴`, detection `TPR = 0.99`, false-positive `FPR = 0.01`:

```
P(attack | alarm) = (0.99·10⁻⁴) / (0.99·10⁻⁴ + 0.01·(1−10⁻⁴))
                  ≈ 9.9e-5 / (9.9e-5 + 9.999e-3) ≈ 0.0098  ≈ 1%.
```

Even a "99% accurate" detector produces ~99 false alarms per true positive when attacks
are rare — why IDS tuning and alert triage dominate operations. NIDS vs HIDS trade
visibility (network-wide, but blind to encrypted payloads) against depth (per-host, but
must be deployed everywhere).

## Q3. Evasion

TTL games, IP fragmentation, and protocol ambiguities let an attacker present different
data to the IDS than to the endpoint (Ptacek–Newsham). Countermeasure: **traffic
normalization** and having the IDS reassemble exactly as the target host would.

## Q4. Denial of Service (recap + defenses)

Volumetric (amplification), protocol (SYN flood), and application (expensive endpoints)
DoS. Defenses layer: SYN cookies, ingress filtering (BCP 38) against spoofing, rate
limiting, anycast + upstream scrubbing for DDoS. Algorithmic-complexity DoS (hash-flooding,
regex catastrophic backtracking) is defeated by randomized/bounded data structures.

## Q5. Anonymity and Tor

- **Goal:** unlinkability of sender and receiver from a network observer.
- **Onion routing:** the client wraps the message in nested encryption for a 3-hop circuit
  (guard → middle → exit). Each relay peels one layer and learns only its predecessor and
  successor. No single honest relay knows both ends.
- **Limits:** a **global passive adversary** can correlate traffic timing/volume at both
  ends; malicious exit relays see plaintext to non-TLS destinations; browser
  fingerprinting deanonymizes at the application layer. Anonymity ≠ confidentiality — use
  HTTPS *over* Tor.

## Q6. Putting it together — defense in depth

No single mechanism is sufficient: memory safety (Projects 1–2 flags), crypto for
confidentiality/integrity/authenticity (HW3–4, Project 2), network defenses + TLS (HW5),
web input handling (HW6, Project 3), and monitoring/anonymity (this HW). Security is the
*conjunction* of all layers, and the attacker needs only the weakest one — the through-line
of CS161.
