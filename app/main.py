from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.llm_client import (
    DEFAULT_OLLAMA_MODEL,
    SKILL_PATH,
    build_soc_user_prompt,
    check_ollama_status,
    generate_soc_explanation,
    load_skill_markdown,
    stream_soc_explanation,
)
from app.ml_engine import (
    CURATED_PRESETS,
    FirewallMLEngine,
    parse_pfsense_batch,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(
    title="Explainable Firewall Anomalies — SOC Analyst",
    description="Classificação de anomalias de firewall pfSense com Random Forest + explicação local via Ollama (llama3.1:8b).",
    version="2.0.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

ml_engine = FirewallMLEngine()


class LogInputRequest(BaseModel):
    direction: Literal["in", "out"] = Field(..., description="Direção do pacote no pfSense (in/out)")
    ttl: int = Field(..., ge=0, le=255, description="IPv4 Time To Live")
    protocol: Literal["tcp", "udp", "icmp", "igmp"] = Field(..., description="Protocolo de rede/transporte")
    length: int = Field(..., ge=0, le=65535, description="Tamanho total do pacote IPv4 em bytes")
    dst_port: int = Field(..., ge=0, le=65535, description="Porta de destino (0 para ICMP/IGMP)")
    data_length: int = Field(..., ge=0, le=65535, description="Tamanho do payload útil em bytes")
    tcp_flags: Literal["S", "SA", "A", "PA", "FA", "FPA", "R", "RA", "none"] = Field(
        ..., description="Flags TCP ('none' para UDP/ICMP/IGMP)"
    )
    action: Literal["pass", "block"] | None = Field(
        default=None,
        description="Ação do firewall (usada apenas quando o modelo .joblib carregado espera essa feature)",
    )
    raw_log: str | None = Field(default=None, description="Linha bruta opcional do pfSense filterlog")
    log_metadata: dict | None = Field(default=None, description="Metadados opcionais extraídos da linha bruta")
    ollama_model: str = Field(default=DEFAULT_OLLAMA_MODEL, description="Modelo Ollama a utilizar")


class RawLogParseRequest(BaseModel):
    raw_log: str = Field(..., min_length=5, description="Uma ou mais linhas brutas do pfSense filterlog")


class BatchAnalyzeRequest(BaseModel):
    raw_logs: str = Field(..., min_length=5, description="Uma ou mais linhas brutas do pfSense filterlog")
    ollama_model: str = Field(default=DEFAULT_OLLAMA_MODEL, description="Modelo Ollama a utilizar")


@app.get("/")
async def serve_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
async def health_check() -> dict:
    ollama_status = await check_ollama_status()
    return {
        "status": "ok",
        "model": ml_engine.get_model_info(),
        "ollama": ollama_status,
        "skill": {
            "path": str(SKILL_PATH),
            "exists": SKILL_PATH.exists(),
            "size_chars": len(load_skill_markdown()) if SKILL_PATH.exists() else 0,
        },
    }


@app.get("/api/skill")
async def get_skill() -> dict:
    try:
        content = load_skill_markdown()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"path": str(SKILL_PATH), "content": content}


@app.get("/api/presets")
async def get_presets() -> dict:
    return {"presets": CURATED_PRESETS}


@app.get("/api/random-sample")
async def get_random_sample(
    label: Literal["any", "0", "1"] = Query(default="any", description="Classe da amostra do dataset"),
) -> dict:
    try:
        sample = ml_engine.get_random_sample(label=label)
        return {"sample": sample}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/parse-log")
async def parse_raw_logs(payload: RawLogParseRequest) -> dict:
    try:
        parsed = parse_pfsense_batch(payload.raw_log)
        first = parsed["entries"][0]
        return {
            "features": first["features"],
            "metadata": first["metadata"],
            "entries": parsed["entries"],
            "skipped": parsed["skipped"],
            "highlights": parsed["highlights"],
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/predict")
async def predict_only(payload: LogInputRequest) -> dict:
    result = ml_engine.predict_and_explain(
        log_features=payload.model_dump(),
        raw_log=payload.raw_log,
        metadata=payload.log_metadata,
    )
    result["llm_prompt_preview"] = build_soc_user_prompt(result)
    return result


@app.post("/api/predict-batch")
async def predict_batch_only(payload: BatchAnalyzeRequest) -> dict:
    try:
        result = ml_engine.predict_and_explain_batch(payload.raw_logs)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result["llm_prompt_preview"] = build_soc_user_prompt(result)
    return result


async def _stream_response_for_result(result: dict, ollama_model: str) -> StreamingResponse:
    prompt_preview = build_soc_user_prompt(result)

    async def event_generator():
        init_payload = {**result, "llm_prompt_preview": prompt_preview}
        yield f"event: prediction\ndata: {json.dumps(init_payload, ensure_ascii=False)}\n\n"

        t0 = time.perf_counter()
        try:
            async for token in stream_soc_explanation(result, model=ollama_model):
                yield f"event: token\ndata: {json.dumps({'token': token}, ensure_ascii=False)}\n\n"
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            yield (
                f"event: done\ndata: "
                f"{json.dumps({'llm_time_ms': elapsed_ms, 'model': ollama_model}, ensure_ascii=False)}\n\n"
            )
        except Exception as exc:
            yield (
                f"event: error\ndata: "
                f"{json.dumps({'error': f'Erro ao comunicar com Ollama ({ollama_model}): {exc}'}, ensure_ascii=False)}\n\n"
            )

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/analyze")
async def analyze_full(payload: LogInputRequest) -> dict:
    result = ml_engine.predict_and_explain(
        log_features=payload.model_dump(),
        raw_log=payload.raw_log,
        metadata=payload.log_metadata,
    )
    t0 = time.perf_counter()
    try:
        explanation = await generate_soc_explanation(result, model=payload.ollama_model)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Falha ao consultar Ollama ({payload.ollama_model}): {exc}",
        ) from exc

    result["llm_explanation"] = explanation
    result["llm_model"] = payload.ollama_model
    result["llm_time_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return result


@app.post("/api/analyze-batch")
async def analyze_batch_full(payload: BatchAnalyzeRequest) -> dict:
    try:
        result = ml_engine.predict_and_explain_batch(payload.raw_logs)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    t0 = time.perf_counter()
    try:
        explanation = await generate_soc_explanation(result, model=payload.ollama_model)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Falha ao consultar Ollama ({payload.ollama_model}): {exc}",
        ) from exc

    result["llm_explanation"] = explanation
    result["llm_model"] = payload.ollama_model
    result["llm_time_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return result


@app.post("/api/analyze/stream")
async def analyze_stream(payload: LogInputRequest) -> StreamingResponse:
    result = ml_engine.predict_and_explain(
        log_features=payload.model_dump(),
        raw_log=payload.raw_log,
        metadata=payload.log_metadata,
    )
    return await _stream_response_for_result(result, payload.ollama_model)


@app.post("/api/analyze-batch/stream")
async def analyze_batch_stream(payload: BatchAnalyzeRequest) -> StreamingResponse:
    try:
        result = ml_engine.predict_and_explain_batch(payload.raw_logs)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _stream_response_for_result(result, payload.ollama_model)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
