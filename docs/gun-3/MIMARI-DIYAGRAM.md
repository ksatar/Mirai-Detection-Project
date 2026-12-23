# Gün 3 – Mimari Diyagram

```mermaid
flowchart TD
    A["logs/auth.log<br/>JSON Lines · primary input"] --> B["File loader"]
    B --> C["JSON parser and validation<br/>required fields: timestamp, source_ip, event"]
    C --> D["Event normalizer<br/>UTC timestamps · source grouping"]
    D --> E["Detection engine"]
    E --> R1["Rule 1 · Repeated auth failures<br/>T1110.001 · threshold"]
    E --> R2["Rule 2 · Default-account success<br/>T1078.001 · signature + context"]
    E --> R3["Rule 3 · Simulated download command<br/>T1105 analogue · signature"]
    R1 --> F["Alert formatter"]
    R2 --> F
    R3 --> F
    F --> G["JSON alert output<br/>timestamp · source · rule_name<br/>attack_technique_id · severity · evidence"]

    P["captures/mirai-lab.pcap.gz<br/>Day 2 corroborating evidence"] -. "manual validation only in v1" .-> H["Analyst review"]
    C --> X["Malformed / incomplete records<br/>skip safely and count parse errors"]
```

**Veri seçimi:** v1'in otomatik girdisi `logs/auth.log` dosyasıdır. PCAP, Gün 2'de toplanan destekleyici ağ kanıtı olarak saklanır; v1'de otomatik ayrıştırılmaz.
