from __future__ import annotations

import os
import random
import re
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = REPO_ROOT / "models" / "trained_third_run.joblib"
DEFAULT_DATASET_PATH = REPO_ROOT / "data" / "processed" / "full_logs_dataset.csv"
DEFAULT_REPORTS_PATH = REPO_ROOT / "reports" / "performance_metrics.txt"

THIRD_RUN_FEATURES = [
    "direction",
    "ttl",
    "protocol",
    "length",
    "dst_port",
    "data_length",
    "tcp_flags",
]

PFSENSE_PATTERN = re.compile(r"filterlog(?:\[\d+\])?: (.*)")
SYSLOG_TS_PATTERN = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

# Curated multi-line and single-line real-world pfSense scenarios
CURATED_PRESETS: list[dict[str, Any]] = [
    {
        "id": "dos_syn_flood_multi",
        "title": "Ataque DoS — TCP SYN Flood SSH (12 linhas)",
        "category": "Anomalia · Multi-Linha (DoS)",
        "mode": "batch",
        "line_count": 12,
        "description": (
            "Rajada de 12 pacotes TCP SYN em 1 segundo vindos do mesmo IP externo (192.168.0.200) "
            "contra a porta 22 (SSH) do servidor, sem payload (length=60, data_length=0), característico de SYN Flood."
        ),
        "raw_log": "\n".join(
            [
                "Oct 14 07:12:01 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10411,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41001,22,0,S,2184930101,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:01 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10412,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41002,22,0,S,2184930102,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:01 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10413,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41003,22,0,S,2184930103,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:01 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10414,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41004,22,0,S,2184930104,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:01 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10415,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41005,22,0,S,2184930105,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:01 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10416,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41006,22,0,S,2184930106,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:02 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10417,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41007,22,0,S,2184930107,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:02 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10418,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41008,22,0,S,2184930108,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:02 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10419,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41009,22,0,S,2184930109,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:02 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10420,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41010,22,0,S,2184930110,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:02 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10421,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41011,22,0,S,2184930111,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 07:12:02 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,10422,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,41012,22,0,S,2184930112,,64240,,mss;sackOK;TS;nop;wscale",
            ]
        ),
    },
    {
        "id": "nmap_port_scan_multi",
        "title": "Port Scan Sequencial Nmap (10 linhas)",
        "category": "Anomalia · Multi-Linha (Recon)",
        "mode": "batch",
        "line_count": 10,
        "description": (
            "Varredura TCP SYN sequencial vinda de 192.168.0.200 sondando 10 portas distintas "
            "(21, 22, 23, 25, 110, 143, 445, 554, 587, 3306) em 2 segundos."
        ),
        "raw_log": "\n".join(
            [
                "Oct 14 06:41:10 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41201,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51410,21,0,S,2184930111,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:10 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41202,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51411,22,0,S,2184930112,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:10 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41203,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51412,23,0,S,2184930113,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:10 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41204,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51413,25,0,S,2184930114,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41205,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51414,110,0,S,2184930115,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41206,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51415,143,0,S,2184930116,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41207,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51416,445,0,S,2184930117,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41208,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51417,554,0,S,2184930118,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41209,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51418,587,0,S,2184930119,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41210,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51419,3306,0,S,2184930120,,64240,,mss;sackOK;TS;nop;wscale",
            ]
        ),
    },
    {
        "id": "icmp_flood_multi",
        "title": "ICMP Flood / Sondagem em Rajada (8 linhas)",
        "category": "Anomalia · Multi-Linha (ICMP)",
        "mode": "batch",
        "line_count": 8,
        "description": (
            "Rajada repetitiva de pacotes ICMP Echo Request direcionados ao servidor 192.168.0.105, "
            "compatível com ICMP Flood ou sondagem ativa de disponibilidade."
        ),
        "raw_log": "\n".join(
            [
                "Oct 14 06:50:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19381,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,1",
                "Oct 14 06:50:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19382,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,2",
                "Oct 14 06:50:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19383,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,3",
                "Oct 14 06:50:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19384,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,4",
                "Oct 14 06:50:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19385,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,5",
                "Oct 14 06:50:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19386,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,6",
                "Oct 14 06:50:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19387,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,7",
                "Oct 14 06:50:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,19388,0,none,1,icmp,84,192.168.0.200,192.168.0.105,request,2104,8",
            ]
        ),
    },
    {
        "id": "mixed_traffic_multi",
        "title": "Lote Misto: Navegação + Port Scan (6 linhas)",
        "category": "Misto · Multi-Linha",
        "mode": "batch",
        "line_count": 6,
        "description": (
            "Mistura de 3 conexões legítimas (HTTPS/DNS/NTP de saída) com 3 tentativas de varredura TCP SYN "
            "de entrada — demonstra o Random Forest isolando cada linha suspeita dentro do lote."
        ),
        "raw_log": "\n".join(
            [
                "Oct 13 02:52:04 pfSense filterlog[35237]: 2,73,,1000002565,em1,match,pass,out,4,0x0,,63,54756,0,DF,6,tcp,60,192.168.0.206,192.168.100.100,36644,443,0,S,1919331189,,64240,,mss;sackOK;TS;nop;wscale",
                "Sep 23 07:35:20 pfSense filterlog[35604]: 1,91,,1789786198,em1,match,pass,in,4,0x0,,64,22735,0,DF,17,udp,62,192.168.100.100,192.168.100.1,41685,53,42",
                "Oct 14 06:41:10 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41201,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51410,22,0,S,2184930111,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 14 06:41:11 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41202,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51411,445,0,S,2184930112,,64240,,mss;sackOK;TS;nop;wscale",
                "Oct 13 02:53:57 pfSense filterlog[35237]: 2,75,,1000002661,em0,match,pass,out,4,0xb8,,64,19830,0,none,17,udp,76,192.168.0.105,200.189.40.8,123,123,56",
                "Oct 14 06:41:12 pfSense filterlog[35237]: 1,80,,1789790564,em0,match,block,in,4,0x0,,64,41203,0,DF,6,tcp,60,192.168.0.200,192.168.0.105,51412,587,0,S,2184930113,,64240,,mss;sackOK;TS;nop;wscale",
            ]
        ),
    },
    {
        "id": "legit_session_multi",
        "title": "Sessão Corporativa Legítima (6 linhas)",
        "category": "Legítimo · Multi-Linha",
        "mode": "batch",
        "line_count": 6,
        "description": (
            "Fluxo normal de estação interna realizando resolução DNS (UDP/53), sincronização NTP (UDP/123) "
            "e navegação HTTP/HTTPS de saída (portas 80 e 443)."
        ),
        "raw_log": "\n".join(
            [
                "Sep 23 07:35:10 pfSense filterlog[35604]: 1,91,,1789786198,em1,match,pass,in,4,0x0,,64,22735,0,DF,17,udp,62,192.168.100.100,192.168.100.1,41685,53,42",
                "Sep 23 07:35:11 pfSense filterlog[35604]: 2,77,,1000002661,em0,match,pass,out,4,0x0,,63,8921,0,DF,6,tcp,60,192.168.0.105,34.223.124.45,8775,80,0,S,147813972,,64240,,mss;sackOK;TS;nop;wscale",
                "Sep 23 07:35:12 pfSense filterlog[35604]: 2,73,,1000002565,em1,match,pass,out,4,0x0,,63,54756,0,DF,6,tcp,60,192.168.0.206,192.168.100.100,36644,443,0,S,1919331189,,64240,,mss;sackOK;TS;nop;wscale",
                "Sep 23 07:35:13 pfSense filterlog[35604]: 2,73,,1000002565,em1,match,pass,out,4,0x0,,63,54757,0,DF,6,tcp,60,192.168.0.206,192.168.100.100,36645,443,0,S,1919331195,,64240,,mss;sackOK;TS;nop;wscale",
                "Sep 23 07:35:15 pfSense filterlog[35604]: 2,77,,1000002661,em0,match,pass,out,4,0xb8,,64,15399,0,none,17,udp,76,192.168.0.105,200.160.7.196,123,123,56",
                "Sep 23 07:35:18 pfSense filterlog[35604]: 1,91,,1789786198,em1,match,pass,in,4,0x0,,64,22739,0,DF,17,udp,68,192.168.100.100,192.168.100.1,41690,53,48",
            ]
        ),
    },
    {
        "id": "single_port_scan_587",
        "title": "Unitário: TCP SYN Porta 587 (1 linha)",
        "category": "Anomalia · Unitário",
        "mode": "unit",
        "line_count": 1,
        "description": "Evento único de tentativa TCP SYN de entrada na porta 587 sem payload (para teste unitário).",
        "raw_log": (
            "Oct 14 06:41:12 pfSense filterlog[35237]: "
            "1,80,,1789790564,em0,match,block,in,4,0x0,,64,41203,0,DF,6,tcp,60,"
            "192.168.0.200,192.168.0.105,51422,587,0,S,2184930122,,64240,,"
            "mss;sackOK;TS;nop;wscale"
        ),
        "features": {
            "direction": "in",
            "ttl": 64,
            "protocol": "tcp",
            "length": 60,
            "dst_port": 587,
            "data_length": 0,
            "tcp_flags": "S",
        },
    },
]


def parse_pfsense_line(raw_line: str) -> dict[str, Any]:
    """Parse a single raw pfSense filterlog IPv4 line extracting ML features + rich network metadata."""
    cleaned = raw_line.strip()
    if not cleaned:
        raise ValueError("A linha de log está vazia.")

    match = PFSENSE_PATTERN.search(cleaned)
    if match:
        csv_data = match.group(1).split(",")
        prefix = cleaned[: match.start()].strip()
        ts_match = SYSLOG_TS_PATTERN.search(prefix)
        timestamp_prefix = ts_match.group(1) if ts_match else prefix
    else:
        csv_data = cleaned.split(",")
        timestamp_prefix = ""

    if len(csv_data) < 20:
        raise ValueError(
            f"Formato pfSense filterlog inválido: esperados >= 20 campos CSV, encontrados {len(csv_data)}."
        )

    ip_version = csv_data[8].strip()
    if ip_version != "4":
        raise ValueError(
            f"Apenas logs IPv4 são suportados pelo modelo treinado (versão IP encontrada: '{ip_version}')."
        )

    action = csv_data[6].strip().lower()
    direction = csv_data[7].strip().lower()
    ttl = int(csv_data[11]) if csv_data[11].strip() else 0
    protocol = csv_data[16].strip().lower()
    length = int(csv_data[17])

    if protocol in ("tcp", "udp") and len(csv_data) >= 23:
        dst_port = int(csv_data[21])
        data_length = int(csv_data[22]) if csv_data[22].strip() else 0
    else:
        dst_port = 0
        data_length = 0

    if protocol == "tcp" and len(csv_data) >= 24 and csv_data[23].strip():
        tcp_flags = csv_data[23].strip()
    else:
        tcp_flags = "none"

    metadata: dict[str, Any] = {
        "timestamp": timestamp_prefix or None,
        "rule_number": csv_data[0].strip() or None,
        "interface": csv_data[4].strip() or None,
        "reason": csv_data[5].strip() or None,
        "action_log": action or None,
        "direction": direction or None,
        "ip_version": f"IPv{ip_version}",
        "tos": csv_data[9].strip() or None,
        "ttl": ttl,
        "ip_flags": csv_data[14].strip() or None,
        "protocol": protocol.upper(),
        "length": length,
        "src_ip": csv_data[18].strip() if len(csv_data) > 18 else None,
        "dst_ip": csv_data[19].strip() if len(csv_data) > 19 else None,
        "src_port": csv_data[20].strip() if protocol in ("tcp", "udp") and len(csv_data) > 20 else None,
        "dst_port": dst_port if protocol in ("tcp", "udp") else None,
        "data_length": data_length,
        "tcp_flags": tcp_flags if protocol == "tcp" else None,
        "icmp_type": csv_data[20].strip() if protocol == "icmp" and len(csv_data) > 20 else None,
        "tcp_window": csv_data[26].strip() if protocol == "tcp" and len(csv_data) > 26 and csv_data[26].strip() else None,
        "tcp_options": csv_data[28].strip() if protocol == "tcp" and len(csv_data) > 28 and csv_data[28].strip() else None,
    }

    return {
        "raw_line": cleaned,
        "features": {
            "action": action,
            "direction": direction,
            "ttl": ttl,
            "protocol": protocol,
            "length": length,
            "dst_port": dst_port,
            "data_length": data_length,
            "tcp_flags": tcp_flags,
        },
        "metadata": metadata,
    }


def _compute_time_span_seconds(timestamps: list[str]) -> dict[str, Any]:
    parsed_dts: list[datetime] = []
    for ts in timestamps:
        if not ts:
            continue
        try:
            parsed_dts.append(datetime.strptime(f"2026 {ts}", "%Y %b %d %H:%M:%S"))
        except ValueError:
            continue
    if len(parsed_dts) < 2:
        return {"start": timestamps[0] if timestamps else None, "end": timestamps[-1] if timestamps else None, "duration_sec": None}
    dt_min = min(parsed_dts)
    dt_max = max(parsed_dts)
    duration = max(0.0, (dt_max - dt_min).total_seconds())
    return {
        "start": dt_min.strftime("%b %d %H:%M:%S"),
        "end": dt_max.strftime("%b %d %H:%M:%S"),
        "duration_sec": duration,
    }


def build_batch_highlights(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Build rich highlighted network summary chips for 1 or N parsed pfSense log lines."""
    n = len(entries)
    if n == 1:
        e = entries[0]
        m = e["metadata"]
        f = e["features"]
        chips: list[dict[str, str]] = []
        if m.get("timestamp"):
            chips.append({"label": "Horário", "value": str(m["timestamp"])})
        if m.get("src_ip"):
            src = f"{m['src_ip']}:{m['src_port']}" if m.get("src_port") else str(m["src_ip"])
            chips.append({"label": "Origem", "value": src})
        if m.get("dst_ip"):
            dst = f"{m['dst_ip']}:{f['dst_port']}" if f["protocol"] in ("tcp", "udp") else str(m["dst_ip"])
            chips.append({"label": "Destino", "value": dst})
        chips.extend(
            [
                {"label": "Direção", "value": f["direction"].upper()},
                {"label": "Protocolo", "value": f["protocol"].upper()},
                {"label": "Porta Destino", "value": str(f["dst_port"])},
                {"label": "Flags TCP", "value": str(f["tcp_flags"])},
                {"label": "TTL", "value": str(f["ttl"])},
                {"label": "Pacote / Payload", "value": f"{f['length']} B / {f['data_length']} B"},
            ]
        )
        if m.get("interface"):
            chips.append({"label": "Interface", "value": str(m["interface"])})
        if m.get("action_log"):
            chips.append({"label": "Ação pfSense", "value": str(m["action_log"]).upper()})
        if m.get("ip_flags"):
            chips.append({"label": "IP Flags", "value": str(m["ip_flags"])})
        if m.get("tcp_window"):
            chips.append({"label": "TCP Window", "value": str(m["tcp_window"])})
        if m.get("icmp_type"):
            chips.append({"label": "Tipo ICMP", "value": str(m["icmp_type"])})
        if m.get("rule_number"):
            chips.append({"label": "Regra pfSense", "value": f"#{m['rule_number']}"})

        return {
            "total_lines": 1,
            "is_batch": False,
            "chips": chips,
            "telemetry": {
                "total_packets": 1,
                "unique_src_ips": [m["src_ip"]] if m.get("src_ip") else [],
                "unique_dst_ips": [m["dst_ip"]] if m.get("dst_ip") else [],
                "unique_dst_ports": [f["dst_port"]],
                "protocols": {f["protocol"]: 1},
                "directions": {f["direction"]: 1},
                "tcp_flags": {f["tcp_flags"]: 1},
                "actions_in_log": {m["action_log"]: 1} if m.get("action_log") else {},
            },
        }

    src_ips = Counter(e["metadata"]["src_ip"] for e in entries if e["metadata"].get("src_ip"))
    dst_ips = Counter(e["metadata"]["dst_ip"] for e in entries if e["metadata"].get("dst_ip"))
    dst_ports = Counter(e["features"]["dst_port"] for e in entries)
    protocols = Counter(e["features"]["protocol"] for e in entries)
    directions = Counter(e["features"]["direction"] for e in entries)
    flags = Counter(e["features"]["tcp_flags"] for e in entries)
    interfaces = Counter(e["metadata"]["interface"] for e in entries if e["metadata"].get("interface"))
    actions_log = Counter(e["metadata"]["action_log"] for e in entries if e["metadata"].get("action_log"))
    ttls = [e["features"]["ttl"] for e in entries]
    lengths = [e["features"]["length"] for e in entries]
    data_lengths = [e["features"]["data_length"] for e in entries]
    timestamps = [e["metadata"]["timestamp"] for e in entries if e["metadata"].get("timestamp")]

    tspan = _compute_time_span_seconds(timestamps)
    duration_sec = tspan["duration_sec"]
    rate_str = None
    if duration_sec is not None:
        eff_dur = max(1.0, duration_sec)
        rate_val = n / eff_dur
        rate_str = f"{n} pkt / {int(duration_sec)}s (~{rate_val:.1f} pkt/s)"

    top_src = ", ".join(f"{ip} ({cnt}x)" for ip, cnt in src_ips.most_common(2)) if src_ips else "N/D"
    top_dst = ", ".join(f"{ip} ({cnt}x)" for ip, cnt in dst_ips.most_common(2)) if dst_ips else "N/D"
    sorted_ports = [str(p) for p, _ in dst_ports.most_common(8)]
    ports_preview = ", ".join(sorted_ports) + (f" (+{len(dst_ports) - 8})" if len(dst_ports) > 8 else "")
    proto_str = ", ".join(f"{k.upper()}:{v}" for k, v in protocols.most_common())
    dir_str = ", ".join(f"{k.upper()}:{v}" for k, v in directions.most_common())
    flags_str = ", ".join(f"{k}:{v}" for k, v in flags.most_common(4))
    iface_str = ", ".join(f"{k}:{v}" for k, v in interfaces.most_common(3))
    action_str = ", ".join(f"{k.upper()}:{v}" for k, v in actions_log.most_common())
    ttl_str = str(ttls[0]) if min(ttls) == max(ttls) else f"{min(ttls)}–{max(ttls)}"
    avg_len = sum(lengths) / n
    avg_data = sum(data_lengths) / n

    chips = [
        {"label": "Total de Pacotes", "value": f"{n} linhas IPv4"},
        {"label": "IPs Origem", "value": f"{len(src_ips)} único(s) · {top_src}"},
        {"label": "IPs Destino", "value": f"{len(dst_ips)} único(s) · {top_dst}"},
        {"label": "Portas Destino", "value": f"{len(dst_ports)} única(s) · {ports_preview}"},
        {"label": "Direção", "value": dir_str},
        {"label": "Protocolos", "value": proto_str},
        {"label": "Flags TCP", "value": flags_str},
        {"label": "TTL", "value": ttl_str},
        {"label": "Tamanho Médio", "value": f"Pacote {avg_len:.0f} B · Payload {avg_data:.1f} B"},
    ]
    if rate_str:
        chips.append({"label": "Janela / Taxa", "value": rate_str})
    if iface_str:
        chips.append({"label": "Interfaces", "value": iface_str})
    if action_str:
        chips.append({"label": "Ação pfSense", "value": action_str})

    return {
        "total_lines": n,
        "is_batch": True,
        "chips": chips,
        "telemetry": {
            "total_packets": n,
            "time_window": tspan,
            "estimated_rate_pps": round(n / max(1.0, duration_sec), 2) if duration_sec is not None else None,
            "unique_src_ips": dict(src_ips.most_common(5)),
            "unique_dst_ips": dict(dst_ips.most_common(5)),
            "unique_dst_ports_count": len(dst_ports),
            "top_dst_ports": dict(dst_ports.most_common(12)),
            "protocols": dict(protocols),
            "directions": dict(directions),
            "tcp_flags": dict(flags),
            "ttl_min": min(ttls),
            "ttl_max": max(ttls),
            "avg_length_bytes": round(avg_len, 1),
            "avg_data_length_bytes": round(avg_data, 1),
            "zero_payload_packets": sum(1 for d in data_lengths if d == 0),
            "interfaces": dict(interfaces),
            "actions_in_log": dict(actions_log),
        },
    }


def parse_pfsense_batch(raw_text: str) -> dict[str, Any]:
    """Parse 1 or more raw pfSense filterlog lines and return parsed items + highlighted summary."""
    raw_lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    if not raw_lines:
        raise ValueError("Nenhuma linha de log foi informada.")

    parsed_entries: list[dict[str, Any]] = []
    skipped_lines: list[dict[str, Any]] = []

    for idx, line in enumerate(raw_lines, start=1):
        try:
            entry = parse_pfsense_line(line)
            entry["line_number"] = idx
            parsed_entries.append(entry)
        except ValueError as exc:
            skipped_lines.append({"line_number": idx, "reason": str(exc), "raw": line[:120]})

    if not parsed_entries:
        first_reason = skipped_lines[0]["reason"] if skipped_lines else "Formato inválido."
        raise ValueError(f"Nenhuma linha IPv4 válida encontrada. Motivo: {first_reason}")

    highlights = build_batch_highlights(parsed_entries)
    return {
        "entries": parsed_entries,
        "skipped": skipped_lines,
        "highlights": highlights,
    }


def _map_encoded_to_group(encoded_name: str) -> str:
    for prefix in ("action_", "direction_", "protocol_", "tcp_flags_"):
        if encoded_name.startswith(prefix):
            return prefix[:-1]
    return encoded_name


def _severity_from_prediction(is_anomaly: bool, anomaly_prob: float) -> dict[str, str]:
    if is_anomaly:
        if anomaly_prob >= 0.85:
            return {"level": "ALTA / CRÍTICA", "code": "critical"}
        if anomaly_prob >= 0.65:
            return {"level": "MÉDIA-ALTA", "code": "high"}
        return {"level": "MÉDIA (Limítrofe)", "code": "medium"}
    if anomaly_prob >= 0.25:
        return {"level": "BAIXA (Atenção)", "code": "low"}
    return {"level": "INFORMATIVA (Normal)", "code": "info"}


class FirewallMLEngine:
    def __init__(
        self,
        model_path: Path | None = None,
        dataset_path: Path | None = None,
    ) -> None:
        env_model = os.environ.get("RF_MODEL_PATH")
        self.model_path = Path(env_model) if env_model else (model_path or DEFAULT_MODEL_PATH)
        self.dataset_path = dataset_path or DEFAULT_DATASET_PATH

        if not self.model_path.exists():
            raise FileNotFoundError(f"Modelo Random Forest não encontrado em: {self.model_path}")

        self.model = joblib.load(self.model_path)
        # Inference runs on 1 to a few dozen rows per request: using n_jobs=1 avoids
        # joblib worker dispatch overhead and suppresses sklearn 1.9's parallel UserWarning.
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1
        self.feature_names_in: list[str] = list(getattr(self.model, "feature_names_in_", []))
        self.uses_action: bool = any(f.startswith("action_") for f in self.feature_names_in)
        self.n_estimators: int = int(getattr(self.model, "n_estimators", len(self.model.estimators_)))
        self.max_depth: int | None = getattr(self.model, "max_depth", None)

        self._trees = [est.tree_ for est in self.model.estimators_]
        self._sample_pool: dict[int, list[dict[str, Any]]] | None = None
        self._metrics_summary: str | None = (
            DEFAULT_REPORTS_PATH.read_text(encoding="utf-8", errors="ignore")
            if DEFAULT_REPORTS_PATH.exists()
            else None
        )

    def get_model_info(self) -> dict[str, Any]:
        grouped_global: dict[str, float] = defaultdict(float)
        raw_global: list[dict[str, Any]] = []
        if hasattr(self.model, "feature_importances_"):
            for name, imp in zip(self.feature_names_in, self.model.feature_importances_):
                imp_f = float(imp)
                grouped_global[_map_encoded_to_group(name)] += imp_f
                raw_global.append({"feature": name, "importance": round(imp_f, 6)})

        raw_global.sort(key=lambda x: -x["importance"])
        grouped_list = [
            {"feature": k, "importance": round(v, 6)}
            for k, v in sorted(grouped_global.items(), key=lambda x: -x[1])
        ]

        schema_notice = None
        if self.uses_action:
            schema_notice = (
                f"O arquivo '{self.model_path.name}' inclui `action_block`/`action_pass`. "
                "Substitua por um `.joblib` treinado com `third_run.py` para usar apenas as 7 features L3/L4."
            )

        return {
            "model_file": self.model_path.name,
            "model_path": str(self.model_path),
            "model_type": type(self.model).__name__,
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "uses_action": self.uses_action,
            "schema_notice": schema_notice,
            "input_features": (["action"] + THIRD_RUN_FEATURES) if self.uses_action else list(THIRD_RUN_FEATURES),
            "third_run_features": list(THIRD_RUN_FEATURES),
            "encoded_features": self.feature_names_in,
            "global_feature_importances": grouped_list,
            "encoded_feature_importances": raw_global[:12],
            "performance_report": self._metrics_summary,
        }

    def encode_single(self, log_features: dict[str, Any]) -> pd.DataFrame:
        row: dict[str, float] = {
            "ttl": float(log_features["ttl"]),
            "length": float(log_features["length"]),
            "dst_port": float(log_features["dst_port"]),
            "data_length": float(log_features["data_length"]),
        }

        categorical_map = {
            "direction": str(log_features["direction"]).strip().lower(),
            "protocol": str(log_features["protocol"]).strip().lower(),
            "tcp_flags": str(log_features["tcp_flags"]).strip(),
        }
        if self.uses_action:
            categorical_map["action"] = str(log_features.get("action") or "pass").strip().lower()

        for col, val in categorical_map.items():
            row[f"{col}_{val}"] = 1.0

        return pd.DataFrame([row]).reindex(columns=self.feature_names_in, fill_value=0.0)

    def _compute_local_xai(
        self, x_vec: np.ndarray, log_features: dict[str, Any]
    ) -> dict[str, Any]:
        n_features = len(self.feature_names_in)
        total_contribs = np.zeros(n_features, dtype=np.float64)
        base_sum = 0.0
        anomaly_votes = 0
        rule_impact: dict[tuple[str, str, float], float] = defaultdict(float)
        rule_count: dict[tuple[str, str, float], int] = defaultdict(int)

        n_trees = len(self._trees)

        for tree in self._trees:
            values = tree.value
            features = tree.feature
            thresholds = tree.threshold
            children_left = tree.children_left
            children_right = tree.children_right

            node = 0
            root_val = values[0, 0]
            p_curr = float(root_val[1] / (root_val[0] + root_val[1]))
            base_sum += p_curr

            while children_left[node] != -1:
                feat_idx = int(features[node])
                thr = float(thresholds[node])
                if x_vec[feat_idx] <= thr:
                    next_node = int(children_left[node])
                    op = "<="
                else:
                    next_node = int(children_right[node])
                    op = ">"

                next_val = values[next_node, 0]
                p_next = float(next_val[1] / (next_val[0] + next_val[1]))
                delta = p_next - p_curr
                total_contribs[feat_idx] += delta

                rule_key = (self.feature_names_in[feat_idx], op, round(thr, 2))
                rule_impact[rule_key] += delta
                rule_count[rule_key] += 1

                node = next_node
                p_curr = p_next

            if p_curr >= 0.5:
                anomaly_votes += 1

        base_value = base_sum / n_trees
        mean_contribs = total_contribs / n_trees

        grouped_contribs: dict[str, float] = defaultdict(float)
        for idx, feat_name in enumerate(self.feature_names_in):
            grouped_contribs[_map_encoded_to_group(feat_name)] += float(mean_contribs[idx])

        grouped_list: list[dict[str, Any]] = []
        for group_name, c in sorted(grouped_contribs.items(), key=lambda kv: -abs(kv[1])):
            grouped_list.append(
                {
                    "feature": group_name,
                    "value": log_features.get(group_name),
                    "contribution": round(c, 6),
                    "contribution_pct": round(c * 100.0, 2),
                    "direction": "anomaly" if c > 0 else ("legitimate" if c < 0 else "neutral"),
                }
            )

        top_rules: list[dict[str, Any]] = []
        for (fname, op, thr), total_delta in sorted(
            rule_impact.items(), key=lambda kv: -abs(kv[1])
        )[:8]:
            mean_delta = total_delta / n_trees
            count = rule_count[(fname, op, thr)]
            top_rules.append(
                {
                    "condition": f"{fname} {op} {thr}",
                    "feature": _map_encoded_to_group(fname),
                    "trees_triggered": count,
                    "trees_pct": round((count / n_trees) * 100.0, 1),
                    "mean_impact_pct": round(mean_delta * 100.0, 2),
                }
            )

        return {
            "method": "TreeInterpreter / Saabas (Decomposição Local)",
            "base_value": round(base_value, 6),
            "base_value_pct": round(base_value * 100.0, 2),
            "tree_votes": {
                "anomaly": anomaly_votes,
                "legitimate": n_trees - anomaly_votes,
                "total": n_trees,
            },
            "feature_contributions": grouped_list,
            "top_decision_rules": top_rules,
        }

    def predict_and_explain(
        self,
        log_features: dict[str, Any],
        raw_log: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()

        normalized = {
            "direction": str(log_features["direction"]).strip().lower(),
            "ttl": int(log_features["ttl"]),
            "protocol": str(log_features["protocol"]).strip().lower(),
            "length": int(log_features["length"]),
            "dst_port": int(log_features["dst_port"]),
            "data_length": int(log_features["data_length"]),
            "tcp_flags": str(log_features["tcp_flags"]).strip(),
        }
        if self.uses_action:
            normalized["action"] = str(log_features.get("action") or "pass").strip().lower()

        df_encoded = self.encode_single(normalized)
        proba = self.model.predict_proba(df_encoded)[0]
        pred_class = int(self.model.classes_[int(np.argmax(proba))])

        legit_prob = float(proba[0])
        anomaly_prob = float(proba[1])
        is_anomaly = pred_class == 1

        x_vec = df_encoded.iloc[0].to_numpy(dtype=np.float64)
        xai = self._compute_local_xai(x_vec, normalized)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        severity = _severity_from_prediction(is_anomaly, anomaly_prob)

        return {
            "mode": "single",
            "input_features": normalized,
            "raw_log": raw_log,
            "log_metadata": metadata,
            "prediction": {
                "is_anomaly": is_anomaly,
                "class_id": pred_class,
                "label": "ANOMALIA" if is_anomaly else "TRÁFEGO LEGÍTIMO",
                "anomaly_probability": round(anomaly_prob, 6),
                "anomaly_probability_pct": round(anomaly_prob * 100.0, 2),
                "legitimate_probability": round(legit_prob, 6),
                "legitimate_probability_pct": round(legit_prob * 100.0, 2),
                "severity": severity,
                "inference_time_ms": elapsed_ms,
            },
            "model_context": {
                "model_file": self.model_path.name,
                "n_estimators": self.n_estimators,
                "uses_action": self.uses_action,
            },
            "xai": xai,
        }

    def predict_and_explain_batch(self, raw_logs: str) -> dict[str, Any]:
        """Classify 1 or N raw pfSense log lines and compute aggregated + per-line XAI."""
        t0 = time.perf_counter()
        parsed = parse_pfsense_batch(raw_logs)
        entries = parsed["entries"]

        if len(entries) == 1:
            e = entries[0]
            single = self.predict_and_explain(
                log_features=e["features"],
                raw_log=e["raw_line"],
                metadata=e["metadata"],
            )
            single["highlights"] = parsed["highlights"]
            single["skipped_lines"] = parsed["skipped"]
            return single

        line_results: list[dict[str, Any]] = []
        contrib_sums: dict[str, float] = defaultdict(float)
        contrib_anom_sums: dict[str, float] = defaultdict(float)
        rule_agg: dict[str, dict[str, Any]] = {}
        base_sum = 0.0
        total_votes_anom = 0

        for e in entries:
            res = self.predict_and_explain(
                log_features=e["features"],
                raw_log=e["raw_line"],
                metadata=e["metadata"],
            )
            p = res["prediction"]
            x = res["xai"]
            base_sum += x["base_value"]
            total_votes_anom += x["tree_votes"]["anomaly"]

            for c in x["feature_contributions"]:
                contrib_sums[c["feature"]] += c["contribution"]
                if p["is_anomaly"]:
                    contrib_anom_sums[c["feature"]] += c["contribution"]

            for r in x["top_decision_rules"]:
                cond = r["condition"]
                if cond not in rule_agg:
                    rule_agg[cond] = {
                        "condition": cond,
                        "feature": r["feature"],
                        "trees_triggered_sum": 0,
                        "impact_sum": 0.0,
                        "lines_seen": 0,
                    }
                rule_agg[cond]["trees_triggered_sum"] += r["trees_triggered"]
                rule_agg[cond]["impact_sum"] += r["mean_impact_pct"]
                rule_agg[cond]["lines_seen"] += 1

            line_results.append(
                {
                    "line_number": e["line_number"],
                    "timestamp": e["metadata"].get("timestamp"),
                    "src_ip": e["metadata"].get("src_ip"),
                    "dst_ip": e["metadata"].get("dst_ip"),
                    "src_port": e["metadata"].get("src_port"),
                    "features": res["input_features"],
                    "is_anomaly": p["is_anomaly"],
                    "label": p["label"],
                    "anomaly_probability_pct": p["anomaly_probability_pct"],
                    "severity": p["severity"],
                }
            )

        n = len(line_results)
        anomaly_count = sum(1 for item in line_results if item["is_anomaly"])
        legit_count = n - anomaly_count
        anomaly_ratio = anomaly_count / n
        mean_anom_prob = sum(item["anomaly_probability_pct"] for item in line_results) / n / 100.0
        max_anom_prob = max(item["anomaly_probability_pct"] for item in line_results) / 100.0

        # Batch verdict: ANOMALIA if any anomaly is detected (highlighting mixed vs pure attack)
        is_batch_anomaly = anomaly_count > 0
        if anomaly_count == n:
            batch_label = f"ANOMALIA EM LOTE ({anomaly_count}/{n} linhas)"
            score_for_sev = mean_anom_prob
        elif anomaly_count > 0:
            batch_label = f"LOTE MISTO — ANOMALIAS DETECTADAS ({anomaly_count}/{n} linhas)"
            score_for_sev = max(mean_anom_prob, max_anom_prob * 0.85)
        else:
            batch_label = f"TRÁFEGO LEGÍTIMO ({legit_count}/{n} linhas)"
            score_for_sev = mean_anom_prob

        # Use average contributions across anomalous lines when anomalies exist (so XAI reflects WHY anomalies triggered),
        # or across all lines when the entire batch is legitimate.
        ref_denom = anomaly_count if anomaly_count > 0 else n
        ref_map = contrib_anom_sums if anomaly_count > 0 else contrib_sums

        grouped_contribs: list[dict[str, Any]] = []
        telemetry = parsed["highlights"]["telemetry"]
        val_summary_map = {
            "direction": ", ".join(f"{k}:{v}" for k, v in telemetry["directions"].items()),
            "protocol": ", ".join(f"{k}:{v}" for k, v in telemetry["protocols"].items()),
            "dst_port": f"{telemetry['unique_dst_ports_count']} porta(s)",
            "data_length": f"média {telemetry['avg_data_length_bytes']} B",
            "length": f"média {telemetry['avg_length_bytes']} B",
            "ttl": (
                str(telemetry["ttl_min"])
                if telemetry["ttl_min"] == telemetry["ttl_max"]
                else f"{telemetry['ttl_min']}–{telemetry['ttl_max']}"
            ),
            "tcp_flags": ", ".join(f"{k}:{v}" for k, v in telemetry["tcp_flags"].items()),
        }
        for feat, total_c in sorted(ref_map.items(), key=lambda kv: -abs(kv[1])):
            mean_c = total_c / ref_denom
            grouped_contribs.append(
                {
                    "feature": feat,
                    "value": val_summary_map.get(feat, "lote"),
                    "contribution": round(mean_c, 6),
                    "contribution_pct": round(mean_c * 100.0, 2),
                    "direction": "anomaly" if mean_c > 0 else ("legitimate" if mean_c < 0 else "neutral"),
                }
            )

        top_rules = []
        for item in sorted(rule_agg.values(), key=lambda x: -abs(x["impact_sum"]))[:8]:
            avg_trees = round(item["trees_triggered_sum"] / item["lines_seen"])
            top_rules.append(
                {
                    "condition": item["condition"],
                    "feature": item["feature"],
                    "trees_triggered": avg_trees,
                    "trees_pct": round((avg_trees / self.n_estimators) * 100.0, 1),
                    "mean_impact_pct": round(item["impact_sum"] / item["lines_seen"], 2),
                }
            )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        base_avg = base_sum / n
        avg_votes = round(total_votes_anom / n)

        return {
            "mode": "batch",
            "highlights": parsed["highlights"],
            "skipped_lines": parsed["skipped"],
            "batch_summary": {
                "total_lines": n,
                "anomaly_count": anomaly_count,
                "legitimate_count": legit_count,
                "anomaly_ratio_pct": round(anomaly_ratio * 100.0, 1),
                "mean_anomaly_prob_pct": round(mean_anom_prob * 100.0, 2),
                "max_anomaly_prob_pct": round(max_anom_prob * 100.0, 2),
            },
            "line_results": line_results,
            "prediction": {
                "is_anomaly": is_batch_anomaly,
                "class_id": 1 if is_batch_anomaly else 0,
                "label": batch_label,
                "anomaly_probability": round(mean_anom_prob, 6),
                "anomaly_probability_pct": round(mean_anom_prob * 100.0, 2),
                "legitimate_probability": round(1.0 - mean_anom_prob, 6),
                "legitimate_probability_pct": round((1.0 - mean_anom_prob) * 100.0, 2),
                "severity": _severity_from_prediction(is_batch_anomaly, score_for_sev),
                "inference_time_ms": elapsed_ms,
            },
            "model_context": {
                "model_file": self.model_path.name,
                "n_estimators": self.n_estimators,
                "uses_action": self.uses_action,
            },
            "xai": {
                "method": "TreeInterpreter / Saabas (Média do Lote)",
                "base_value": round(base_avg, 6),
                "base_value_pct": round(base_avg * 100.0, 2),
                "tree_votes": {
                    "anomaly": avg_votes,
                    "legitimate": self.n_estimators - avg_votes,
                    "total": self.n_estimators,
                },
                "feature_contributions": grouped_contribs,
                "top_decision_rules": top_rules,
            },
        }

    def _ensure_sample_pool(self) -> dict[int, list[dict[str, Any]]]:
        if self._sample_pool is not None:
            return self._sample_pool

        pool: dict[int, list[dict[str, Any]]] = {0: [], 1: []}
        if not self.dataset_path.exists():
            self._sample_pool = pool
            return pool

        df = pd.read_csv(self.dataset_path)
        for cls in (0, 1):
            subset = df[df["is_anomaly"] == cls]
            if len(subset) > 0:
                sampled = subset.sample(n=min(150, len(subset)), random_state=42)
                for rec in sampled.to_dict(orient="records"):
                    pool[cls].append(
                        {
                            "action": str(rec.get("action", "pass")),
                            "direction": str(rec["direction"]),
                            "ttl": int(rec["ttl"]),
                            "protocol": str(rec["protocol"]),
                            "length": int(rec["length"]),
                            "dst_port": int(rec["dst_port"]),
                            "data_length": int(rec["data_length"]),
                            "tcp_flags": str(rec["tcp_flags"]),
                            "ground_truth": int(rec["is_anomaly"]),
                        }
                    )
        self._sample_pool = pool
        return pool

    def get_random_sample(self, label: str = "any") -> dict[str, Any]:
        pool = self._ensure_sample_pool()
        if label == "0" and pool[0]:
            return random.choice(pool[0])
        if label == "1" and pool[1]:
            return random.choice(pool[1])
        combined = pool[0] + pool[1]
        if not combined:
            raise FileNotFoundError("Dataset não encontrado para sorteio de amostras.")
        return random.choice(combined)
