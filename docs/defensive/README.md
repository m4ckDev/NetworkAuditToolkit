# Defensive Guides

The other half of auditing: knowing what attacks look like from the
defender's chair, and the controls that make them fail or get caught.

- [WiFi attack detection](wifi-attack-detection.md) — deauth floods, rogue APs,
  and jamming: how to spot them, and how 802.11w PMF and WPA3 blunt them
- [Credential hygiene](credential-hygiene.md) — auditing your own machines for
  weak credential storage, unprotected SSH keys, and plaintext secrets
- [Persistence audit](persistence-audit.md) — inventorying autostart entries
  with `src/persistence_audit.py` and reviewing them against a baseline
- [Exfiltration detection](exfiltration-detection.md) — beaconing, DNS abuse,
  and unusual egress: patterns and where to look for them
- [Injection & tampering detection](injection-tampering-detection.md) —
  Sysmon signals for process injection, and spotting blinded ETW/AMSI/logging

## Companion scripts

- `src/persistence_audit.py` — autostart inventory for the persistence guide
- `src/dns_log_analyzer.py` — flags long/high-entropy labels, TXT-heavy domains,
  and metronome-regular query timing in a DNS log you supply
- `src/rogue_ap_detector.py` — diffs an airodump-ng survey CSV against your AP
  inventory and flags unknown BSSIDs on your SSIDs
- `src/ssh_key_audit.py` — reports permissions and passphrase status for your
  own SSH keys (names and status only, never key material)

Every guide and script assumes systems you own or are authorized to assess.
