from __future__ import annotations

import json
import os
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_PATH = REPO_ROOT / "skills" / "soc_analyst_skill.md"
DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
DEFAULT_OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "llama3.1:8b")
DEFAULT_OLLAMA_NUM_CTX = int(os.environ.get("OLLAMA_NUM_CTX", "4096"))


def load_skill_markdown() -> str:
    if not SKILL_PATH.exists():
        raise FileNotFoundError(f"Arquivo de skill não encontrado em: {SKILL_PATH}")
    return SKILL_PATH.read_text(encoding="utf-8")


def build_soc_user_prompt(analysis_result: dict[str, Any]) -> str:
    """
    Build a network-security-oriented prompt for the SOC Analyst LLM.
    Supports both single-line unit analysis and multi-line batch log analysis.
    Deliberately emphasizes network telemetry and human-readable feature drivers
    rather than raw scikit-learn decision tree split thresholds.
    """
    pred = analysis_result["prediction"]
    xai = analysis_result["xai"]
    is_batch = analysis_result.get("mode") == "batch"

    lines: list[str] = [
        "Analise os dados de tráfego de firewall pfSense abaixo e redija o parecer de Analista de SOC focado em fundamentos de redes TCP/IP e segurança de redes, seguindo exatamente a estrutura da sua Skill.",
        "",
    ]

    if is_batch:
        bs = analysis_result["batch_summary"]
        tel = analysis_result["highlights"]["telemetry"]
        lines.extend(
            [
                "## Resumo do Lote de Logs Analisado (Múltiplas Linhas)",
                f"- Total de pacotes IPv4 analisados: `{bs['total_lines']}`",
                f"- Classificados como ANOMALIA pelo Random Forest: `{bs['anomaly_count']}` (`{bs['anomaly_ratio_pct']}%`)",
                f"- Classificados como LEGÍTIMO pelo Random Forest: `{bs['legitimate_count']}`",
                f"- Probabilidade média de anomalia no lote: `{bs['mean_anomaly_prob_pct']:.2f}%` (máxima: `{bs['max_anomaly_prob_pct']:.2f}%`)",
                f"- Veredito geral: **{pred['label']}** | Severidade sugerida: `{pred['severity']['level']}`",
                "",
                "## Telemetria Agregada de Rede (L3/L4)",
                f"- IPs de origem observados: `{json.dumps(tel['unique_src_ips'], ensure_ascii=False)}`",
                f"- IPs de destino observados: `{json.dumps(tel['unique_dst_ips'], ensure_ascii=False)}`",
                f"- Portas de destino (`{tel['unique_dst_ports_count']}` única(s)): `{json.dumps(tel['top_dst_ports'], ensure_ascii=False)}`",
                f"- Direções: `{json.dumps(tel['directions'], ensure_ascii=False)}`",
                f"- Protocolos: `{json.dumps(tel['protocols'], ensure_ascii=False)}`",
                f"- Flags TCP: `{json.dumps(tel['tcp_flags'], ensure_ascii=False)}`",
                f"- TTL observado: `{tel['ttl_min']}` a `{tel['ttl_max']}`",
                f"- Tamanho médio do pacote: `{tel['avg_length_bytes']}` bytes | Payload médio (`data_length`): `{tel['avg_data_length_bytes']}` bytes (`{tel['zero_payload_packets']}/{bs['total_lines']}` pacotes sem payload)",
            ]
        )
        if tel.get("time_window") and tel["time_window"].get("start"):
            tw = tel["time_window"]
            rate = f" (~{tel['estimated_rate_pps']} pkt/s)" if tel.get("estimated_rate_pps") else ""
            lines.append(
                f"- Janela temporal: `{tw['start']}` até `{tw['end']}` (duração `{tw['duration_sec']}s`{rate})"
            )
        if tel.get("actions_in_log"):
            lines.append(
                f"- Ação registrada no pfSense (apenas contexto do log, NÃO usada pelo Random Forest): `{json.dumps(tel['actions_in_log'], ensure_ascii=False)}`"
            )

        lines.append("")
        lines.append("## Amostra das Linhas Classificadas no Lote")
        for row in analysis_result["line_results"][:15]:
            f = row["features"]
            src = f"{row['src_ip']}:{row['src_port']}" if row.get("src_ip") and row.get("src_port") else (row.get("src_ip") or "N/D")
            dst = f"{row['dst_ip']}:{f['dst_port']}" if row.get("dst_ip") else f"porta {f['dst_port']}"
            ts = f"[{row['timestamp']}] " if row.get("timestamp") else ""
            lines.append(
                f"- Linha {row['line_number']}: {ts}{src} -> {dst} | dir={f['direction']} proto={f['protocol']} flags={f['tcp_flags']} ttl={f['ttl']} len={f['length']}B payload={f['data_length']}B => **{row['label']}** ({row['anomaly_probability_pct']:.1f}%)"
            )
        if len(analysis_result["line_results"]) > 15:
            lines.append(f"- ... (+{len(analysis_result['line_results']) - 15} linhas adicionais no mesmo lote)")
    else:
        feats = analysis_result["input_features"]
        lines.append("## Dados do Pacote Analisado (Evento Único — L3/L4)")
        for k, v in feats.items():
            lines.append(f"- `{k}`: `{v}`")

        meta = analysis_result.get("log_metadata")
        if meta:
            useful_meta = {
                k: v
                for k, v in meta.items()
                if v is not None and k in ("timestamp", "interface", "src_ip", "src_port", "dst_ip", "action_log", "ip_flags", "tcp_window", "icmp_type")
            }
            if useful_meta:
                lines.append(
                    "- Contexto adicional do log pfSense (NÃO usado pelo Random Forest): "
                    + json.dumps(useful_meta, ensure_ascii=False)
                )

        lines.extend(
            [
                "",
                "## Resultado do Classificador Random Forest",
                f"- Veredito: **{pred['label']}** (probabilidade de anomalia: **{pred['anomaly_probability_pct']:.2f}%**)",
                f"- Severidade SOC sugerida: `{pred['severity']['level']}`",
            ]
        )

    lines.extend(
        [
            "",
            "## Principais Sinais de Rede que Pesaram na Classificação",
        ]
    )
    for item in xai["feature_contributions"][:5]:
        if abs(item["contribution_pct"]) < 0.05:
            continue
        sign = "+" if item["contribution_pct"] >= 0 else ""
        sense = "indicador de ANOMALIA" if item["direction"] == "anomaly" else "indicador de NORMALIDADE"
        lines.append(
            f"- `{item['feature']}` = `{item['value']}` ({sign}{item['contribution_pct']:.2f}% -> {sense})"
        )

    lines.extend(
        [
            "",
            "Explique o motivo da classificação usando a lógica de redes TCP/IP e segurança de perímetro (sem listar cortes internos de árvores nem limites numéricos artificiais do algoritmo).",
        ]
    )
    return "\n".join(lines)


async def check_ollama_status(
    base_url: str = DEFAULT_OLLAMA_URL,
    default_model: str = DEFAULT_OLLAMA_MODEL,
) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(f"{base_url}/api/tags")
            resp.raise_for_status()
            data = resp.json()
            models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
            has_default = any(
                m == default_model or m.startswith(f"{default_model}:")
                for m in models
            )
            return {
                "online": True,
                "base_url": base_url,
                "default_model": default_model,
                "default_model_available": has_default,
                "available_models": models,
                "error": None,
            }
    except Exception as exc:
        return {
            "online": False,
            "base_url": base_url,
            "default_model": default_model,
            "default_model_available": False,
            "available_models": [],
            "error": str(exc),
        }


async def stream_soc_explanation(
    analysis_result: dict[str, Any],
    model: str = DEFAULT_OLLAMA_MODEL,
    base_url: str = DEFAULT_OLLAMA_URL,
) -> AsyncGenerator[str, None]:
    skill_prompt = load_skill_markdown()
    user_prompt = build_soc_user_prompt(analysis_result)

    payload = {
        "model": model,
        "stream": True,
        "keep_alive": "10m",
        "messages": [
            {"role": "system", "content": skill_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "options": {
            "temperature": 0.2,
            "top_p": 0.9,
            "num_ctx": DEFAULT_OLLAMA_NUM_CTX,
        },
    }

    timeout = httpx.Timeout(connect=10.0, read=180.0, write=30.0, pool=10.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        async with client.stream("POST", f"{base_url}/api/chat", json=payload) as response:
            if response.status_code != 200:
                body = (await response.aread()).decode("utf-8", errors="ignore")
                raise RuntimeError(f"Erro HTTP {response.status_code} do Ollama: {body}")

            async for line in response.aiter_lines():
                if not line.strip():
                    continue
                chunk = json.loads(line)
                content = chunk.get("message", {}).get("content", "")
                if content:
                    yield content
                if chunk.get("done"):
                    break


async def generate_soc_explanation(
    analysis_result: dict[str, Any],
    model: str = DEFAULT_OLLAMA_MODEL,
    base_url: str = DEFAULT_OLLAMA_URL,
) -> str:
    parts: list[str] = []
    async for token in stream_soc_explanation(analysis_result, model=model, base_url=base_url):
        parts.append(token)
    return "".join(parts)
