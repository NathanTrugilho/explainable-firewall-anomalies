@echo off
chcp 65001 >nul
setlocal
title Explainable Firewall Anomalies - Analista de SOC

cd /d "%~dp0"

echo ==============================================================
echo   Explainable Firewall Anomalies - Analista de SOC (Local)
echo ==============================================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo [ERRO] Ambiente virtual .venv nao encontrado em "%cd%\.venv".
    echo Crie o ambiente virtual e instale as dependencias antes de continuar.
    echo.
    pause
    exit /b 1
)

echo [1/3] Verificando servico local do Ollama (localhost:11434)...
".venv\Scripts\python.exe" -c "import socket, sys; s = socket.socket(); s.settimeout(1.5); rc = s.connect_ex(('127.0.0.1', 11434)); s.close(); sys.exit(0 if rc == 0 else 1)"
if errorlevel 1 (
    where ollama >nul 2>&1
    if not errorlevel 1 (
        echo       Ollama nao estava ativo. Iniciando 'ollama serve' em segundo plano...
        start "Ollama Server" /min cmd /c "ollama serve"
        timeout /t 3 /nobreak >nul
    ) else (
        echo [AVISO] Ollama nao foi encontrado no PATH. A classificacao RF funcionara normalmente,
        echo         mas a explicacao LLM exige o Ollama ativo em http://localhost:11434.
    )
) else (
    echo       Ollama ativo em http://127.0.0.1:11434.
)

echo [2/3] Preparando abertura automatica do navegador em http://127.0.0.1:8000 ...
start "" /b ".venv\Scripts\python.exe" "app\open_browser.py"

echo [3/3] Iniciando servidor FastAPI / Uvicorn...
echo       Acesse: http://127.0.0.1:8000
echo       Pressione Ctrl+C nesta janela para encerrar a aplicacao.
echo.

".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

if errorlevel 1 (
    echo.
    echo [ERRO] O servidor foi encerrado com erro.
    pause
)
endlocal
