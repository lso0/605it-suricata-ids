# 605IT – Suricata brute-force detection: artefact

Offline evaluation of Suricata 8.0.8 (ET Open vs. ET Open + rate-based rules) on CSE-CIC-IDS2018, and the drop rules used on the live router.

| Folder | File | What it is |
|---|---|---|
| scripts | run-set.sh | Offline replay of the CSE-CIC-IDS2018 Wednesday 14/02/2018 pcaps through Suricata 8.0.8 (14 Docker containers) |
| scripts | analyse.py | Summarises the EVE alerts per rule set into summary.json |
| config | suricata-run.yaml | Suricata configuration used for the offline runs |
| config | suricata-default.yaml | Unmodified default Suricata configuration, for comparison |
| rules | B-tuned.rules | The two added rate-based alert rules (sid 1000001, 1000002); set B = ET Open + these |
| rules | router-drop.rules | The two drop rules used on the live router (sid 1000003, 1000004) |
| results | summary.json | Offline results for set A (default) and set B (tuned) |
| results | *.png | Charts of those results |

Rule set A is the ET Open rule set as fetched by suricata-update on 08/12/2026; it is not copied here (about 46 MB).
The dataset is not included; it is available from the Canadian Institute for Cybersecurity.
The scripts were set up with Claude Code, as declared in the report's AI Use Statement.
