# net-router-log-analyzer

**Network device log analyser — Python, standard library only**

Reads router/switch log files offline and answers the first questions you ask during troubleshooting: which messages repeat most, which interfaces flap, and which lines mention a given interface or keyword. Cisco-style `%FACILITY-SEVERITY-MNEMONIC` lines and generic syslog lines are both handled.

> **Sample data:** `samples/router.log` is **synthetic** — invented timestamps, hostnames and interface events created for this repo. No real device log was accessed.

## Run

```bash
python3 src/net_router_log_analyzer.py samples/router.log
```

Example output with the shipped sample:

```
Lines analysed: 9 (unparsed: 1)

By mnemonic:
  UPDOWN               4
  CHANGED              2
  UNPARSED             1
  CONFIG_I             1
  ADJCHG               1

By interface:
  GigabitEthernet0/1   5
  GigabitEthernet0/2   2
```

(The leading `! SYNTHETIC...` comment line in the sample counts as the 1 unparsed line — unparsed lines are always reported, never silently dropped.)

Filter to one interface or keyword, or get machine-readable counts:

```bash
python3 src/net_router_log_analyzer.py samples/router.log --interface GigabitEthernet0/1
python3 src/net_router_log_analyzer.py samples/router.log --keyword "changed state to down" --json
```

Exit code is `0` on success and `2` if the log file cannot be read.

### Arguments

| Flag | Meaning |
| --- | --- |
| `path` | Log file to analyse |
| `--interface SUBSTRING` | Only lines whose interface matches, e.g. `GigabitEthernet0/1` or `0/1` |
| `--keyword TEXT` | Only lines whose message contains the text (case-insensitive) |
| `--top N` | Rows per ranking (default `10`; `0` = all) |
| `--json` | Print count summaries as JSON |

## Test

Standard library only — no dependencies to install:

```bash
python3 -m unittest discover -s tests -v
```

## How it works

1. Parse each line: Cisco `%FACILITY-SEVERITY-MNEMONIC: message` pattern first, then generic syslog host/message, else count it as `UNPARSED`.
2. Extract the interface name (GigabitEthernet, FastEthernet, Serial, Loopback, Vlan, …) from the message.
3. Count by mnemonic, interface and severity; apply the optional interface/keyword filters before counting.

## Limitations

- Tuned for Cisco-style and simple syslog lines as shown in the sample; heavily custom formats may land in `UNPARSED` (which is why that count is always shown).
- Counting only — no alerting, streaming, or device connection. That keeps it safe to run on exported logs anywhere.

## License

MIT — see `LICENSE`.
