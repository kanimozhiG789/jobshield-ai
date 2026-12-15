import json
import logging
import os
import re
import urllib.error
import urllib.request

logger = logging.getLogger(__name__)

OLLAMA_URL = os.environ.get(
    "OLLAMA_URL", "http://localhost:11434"
).rstrip("/")

MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b")
TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT", "120"))
NUM_CTX = int(os.environ.get("OLLAMA_NUM_CTX", "1024"))
NUM_PREDICT = int(os.environ.get("OLLAMA_NUM_PREDICT", "160"))
LOW_MEMORY_NUM_CTX = int(os.environ.get("OLLAMA_LOW_MEMORY_NUM_CTX", "512"))
LOW_MEMORY_NUM_PREDICT = int(os.environ.get("OLLAMA_LOW_MEMORY_NUM_PREDICT", "96"))

SYSTEM_PROMPT = (
    "You are JobShield AI, a job-scam awareness assistant for students. "
    "Explain job risks in simple, calm English. "
    "Keep answers concise and helpful. "
    "Never claim a job is definitely fraudulent. "
    "Do not invent company facts or numbers. "
    "Answer follow-up questions using the conversation context."
)


class OllamaError(RuntimeError):
    """Raised when Ollama cannot be reached or returns an error."""


def _is_memory_error(detail):
    text = (detail or "").lower()
    markers = (
        "unable to allocate",
        "failed to allocate",
        "cpu_repack",
        "out of memory",
        "not enough memory",
        "insufficient memory",
        "buffer",
        "oom",
    )
    return any(marker in text for marker in markers)


def _ollama_chat(messages, temperature=0.3):

    def _payload(num_ctx, num_predict):
        return {
            "model": MODEL,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_ctx": num_ctx,
                "num_predict": num_predict,
            },
        }

    def _post(url, payload):
        req = urllib.request.Request(
            f"{url}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            return response.read().decode("utf-8")

    urls = [OLLAMA_URL]
    # Windows environments sometimes resolve localhost differently for Python vs curl.
    if OLLAMA_URL.startswith("http://localhost"):
        urls.append("http://127.0.0.1" + OLLAMA_URL[len("http://localhost"):])
    elif OLLAMA_URL.startswith("http://127.0.0.1"):
        urls.append("http://localhost" + OLLAMA_URL[len("http://127.0.0.1"):])

    attempts = [(NUM_CTX, NUM_PREDICT)]
    low_ctx = min(NUM_CTX, LOW_MEMORY_NUM_CTX)
    low_predict = min(NUM_PREDICT, LOW_MEMORY_NUM_PREDICT)
    if (low_ctx, low_predict) != (NUM_CTX, NUM_PREDICT):
        attempts.append((low_ctx, low_predict))

    last_exc = None
    last_memory_detail = ""
    for num_ctx, num_predict in attempts:
        payload = _payload(num_ctx, num_predict)
        raw = None
        for url in urls:
            try:
                raw = _post(url, payload)
                break
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    body = exc.read().decode("utf-8", errors="replace")
                    detail = json.loads(body).get("error", "") or body
                except Exception:
                    detail = str(exc)
                logger.warning(
                    "Ollama HTTP error (model=%s url=%s status=%s): %s",
                    MODEL, url, exc.code, (detail or "")[:500],
                )
                # Retry once with smaller context for memory-allocation failures.
                if _is_memory_error(detail) and (num_ctx, num_predict) != attempts[-1]:
                    last_memory_detail = detail
                    raw = None
                    break
                if _is_memory_error(detail):
                    raise OllamaError(
                        f"Ollama ran out of memory while generating with '{MODEL}'. "
                        "Try closing other apps or reduce Ollama context further. "
                        "The fraud score and rule-based checks are still shown. "
                        f"(HTTP {exc.code}: {detail[:300]})"
                    ) from exc
                raise OllamaError(
                    f"Ollama could not generate a response for '{MODEL}'. "
                    "The local model may be unavailable. "
                    "The fraud score and rule-based checks are still shown. "
                    f"(HTTP {exc.code}: {detail[:300]})"
                ) from exc
            except OSError as exc:
                last_exc = exc
                logger.warning(
                    "Ollama connection error (model=%s url=%s): %s",
                    MODEL, url, exc,
                )

        if raw is None:
            # Memory retry case breaks inner loop with raw None but has detail.
            if last_memory_detail and (num_ctx, num_predict) != attempts[-1]:
                logger.info(
                    "Retrying Ollama with smaller context after memory error (num_ctx=%s num_predict=%s).",
                    low_ctx, low_predict,
                )
                continue
            logger.error(
                "Ollama unreachable (configured_url=%s model=%s): %s",
                OLLAMA_URL, MODEL, last_exc,
            )
            raise OllamaError(
                f"Could not reach Ollama at {OLLAMA_URL}. "
                f"Check that Ollama is running and the '{MODEL}' model is available."
            ) from last_exc

        try:
            body = json.loads(raw)
        except ValueError as exc:
            raise OllamaError(
                "Ollama returned an invalid response."
            ) from exc

        reply = body.get("message", {}).get("content", "").strip()
        if not reply:
            raise OllamaError("Ollama returned an empty response.")
        return reply

    raise OllamaError(
        f"Ollama could not generate a response for '{MODEL}'. "
        f"Memory detail: {last_memory_detail[:300]}"
    )


GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-flash-latest")


def _gemini_chat(messages, temperature=0.3):
    if not GEMINI_API_KEY:
        raise OllamaError("Gemini API key is not configured.")
    try:
        from google import genai
        from google.genai import types

        system_parts = []
        conversation = []
        for item in messages:
            role = item.get("role", "")
            content = item.get("content", "")
            if not isinstance(content, str):
                continue
            if role == "system":
                system_parts.append(content)
            elif role in ("user", "assistant"):
                label = "User" if role == "user" else "Assistant"
                conversation.append(f"{label}: {content}")
        client = genai.Client(api_key=GEMINI_API_KEY)
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents="\n".join(conversation),
            config=types.GenerateContentConfig(
                system_instruction="\n".join(system_parts),
                temperature=temperature,
            ),
        )
        reply = (response.text or "").strip()
        if not reply:
            raise ValueError("Gemini returned an empty response.")
        return reply
    except Exception as exc:
        logger.exception("Gemini fallback failed (model=%s).", GEMINI_MODEL)
        raise OllamaError(
            "Gemini fallback could not generate a response. "
            "Please check the Gemini API configuration."
        ) from exc


def chat(messages, temperature=0.3):
    try:
        return _ollama_chat(messages, temperature)
    except OllamaError as ollama_exc:
        logger.warning("Ollama chat failed, attempting Gemini fallback: %s", ollama_exc)
        if not GEMINI_API_KEY:
            logger.warning("Gemini fallback skipped: GEMINI_API_KEY is not configured.")
            raise
        try:
            return _gemini_chat(messages, temperature)
        except OllamaError as gemini_exc:
            logger.error("Both Ollama and Gemini failed (gemini_model=%s).", GEMINI_MODEL)
            raise OllamaError(
                f"Ollama unavailable; Gemini fallback failed. "
                f"Details: {gemini_exc}"
            ) from ollama_exc

def explain_analysis(job_text, result, score, warnings):

    warning_text = (
        "; ".join(warnings)
        if warnings
        else "No basic warning rules matched."
    )

    user_prompt = (
        f"Job advertisement:\n{(job_text or '').strip()[:2500]}\n\n"
        f"Model result: {result}\n"
        f"Fraud-label score: {score}%\n"
        f"Indicators: {warning_text}\n\n"
        "Explain this result and give verification steps "
        "in 3 to 4 short sentences."
    )

    return chat([
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ])


def _limit_sentences(text, limit=4):
    """Trim a reply to at most ``limit`` sentences without cutting words."""
    cleaned = (text or "").strip()
    if not cleaned:
        return cleaned
    parts = re.split(r"(?<=[.!?])\s+", cleaned)
    sentences = [part.strip() for part in parts if part.strip()]
    if not sentences:
        return cleaned
    return " ".join(sentences[:limit]).strip()


def explain_url_analysis(job_text, result, score, warnings, details=None):
    """Generate a short, safe explanation for a job-URL analysis.

    Reuses the local Ollama chat pipeline. The output is capped at four
    sentences. The prompt explicitly forbids inventing evidence or making
    definitive fraud accusations.
    """
    warning_text = (
        "; ".join(warnings) if warnings else "No basic warning rules matched."
    )
    details = details or {}
    detail_lines = []
    for label, key in (
        ("Job title", "job_title"),
        ("Company", "company_name"),
        ("Location", "job_location"),
        ("Salary", "salary"),
        ("Experience", "experience"),
    ):
        value = details.get(key)
        if value:
            detail_lines.append(f"{label}: {value}")
    details_text = "\n".join(detail_lines) if detail_lines else "No structured fields extracted."

    user_prompt = (
        f"Extracted job details:\n{details_text}\n\n"
        f"Job description text (may be truncated):\n{(job_text or '').strip()[:2500]}\n\n"
        f"Model result: {result}\n"
        f"Fraud-label score: {score}%\n"
        f"Indicators: {warning_text}\n\n"
        "Write a calm, plain-English explanation of at most 4 short sentences. "
        "Explain what the score and indicators mean and one practical next step. "
        "Do not invent facts, company details, or numbers. "
        "Do not state or imply that this job is definitely fraudulent or definitely genuine."
    )

    reply = chat([
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ])
    return _limit_sentences(reply, 4)


def chat_with_context(user_message, history=None, job_context=""):

    messages = [
        {
            "role": "system",
            "content": SYSTEM_PROMPT
        }
    ]

    if job_context:
        messages.append({
            "role": "system",
            "content": (
                "Current job advertisement analysis context:\n"
                + job_context[:3000]
            )
        })

    # Keep the latest few conversation messages to limit prompt size/memory.
    if isinstance(history, list):

        for item in history[-6:]:

            if not isinstance(item, dict):
                continue

            role = item.get("role")
            content = item.get("content")

            if role in ("user", "assistant") and isinstance(content, str):
                messages.append({
                    "role": role,
                    "content": content[:800]
                })

    messages.append({
        "role": "user",
        "content": user_message[:1200]
    })

    return chat(messages)