# HW5 — Network Security

## Q1. Threat models: on-path, off-path, in-path

- **Off-path (blind):** can spoof source IPs but cannot see the victims' packets. Must
  *guess* per-connection secrets.
- **On-path (eavesdropper):** sees packets, can inject, but the real packets also arrive
  (race).
- **In-path (MITM):** sees, modifies, drops. Strongest.

## Q2. TCP spoofing / injection

TCP trusts the 4-tuple + 32-bit sequence numbers. An **off-path** attacker injecting into
an existing connection must guess a 32-bit ISN. `verify_hw.py` quantifies it:
`P(correct) = packets / 2^32` — even 10^8 spoofed packets give only ~2.3 × 10⁻². With
**random** ISNs this is infeasible; historically *predictable* ISNs made it trivial
(Mitnick). An **on-path** attacker reads the seq and injects a forged segment (e.g. a
reset or content) that wins the race against the real server — the basis of TCP RST
injection and the Great-Firewall-style injection.

## Q3. DHCP and ARP

Both are unauthenticated LAN protocols. A rogue **DHCP** server answering `DISCOVER`
first can set itself as the victim's default gateway/DNS ⇒ MITM. **ARP spoofing** (gratuitous
`is-at` replies) poisons the victim's IP→MAC map to redirect LAN traffic. Defenses: DHCP
snooping, dynamic ARP inspection, or just: don't trust the LAN — use TLS end-to-end.

## Q4. DNS cache poisoning and Kaminsky

DNS/UDP resolvers accept the first answer matching the 16-bit query ID + question. An
**off-path** attacker floods spoofed answers; birthday-style, and Kaminsky's trick of
querying many random subdomains, made the 16-bit ID guessable. Mitigations: **source-port
randomization** (adds ~16 bits of entropy), 0x20 case randomization, and cryptographically:
**DNSSEC**, which signs records up a chain of trust so forged answers fail signature
verification. DNSSEC provides integrity/authenticity, **not** confidentiality.

## Q5. TLS handshake (what each step defends)

1. `ClientHello`/`ServerHello` — negotiate cipher suite + randoms (freshness vs replay).
2. **Certificate** — server proves identity; client verifies the chain to a trusted root
   (closes the DH MITM from HW4).
3. **(EC)DHE** — ephemeral key agreement ⇒ **forward secrecy** (a later key compromise
   doesn't decrypt past traffic).
4. `Finished` MAC over the transcript — detects any tampering/downgrade.
5. AEAD record layer — confidentiality + integrity for application data.

## Q6. Denial of service

- **SYN flood:** spoofed half-open connections exhaust the backlog. **SYN cookies**
  encode the connection state in the ISN so the server keeps no state until the ACK.
- **Amplification** (DNS/NTP/memcached): spoof the victim's IP as source of a small query
  to a server with a large response; amplification factor = response/request. Defense:
  ingress filtering (BCP 38) to stop source spoofing; rate limiting.
- **Distributed** DoS from botnets can't be stopped at the host — needs upstream scrubbing.

## Q7. Firewalls (bridge to HW7)

A stateless packet filter matches 5-tuples; a stateful firewall tracks connections; an
application firewall/proxy inspects payloads. Default-deny inbound is the baseline. None
of these authenticate content — they complement, not replace, end-to-end crypto.
