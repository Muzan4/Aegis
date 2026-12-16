"""Hugging Face Gradio 6 Space entrypoint with FastAPI routes attached."""

from __future__ import annotations

try:
    import spaces  # Must be imported before torch/transformers on ZeroGPU
except ImportError:
    pass

import json
import threading
import gradio as gr

from backend.core.analyzer import run_analysis
from backend.core.nlp import init_nlp_model
from backend.main import app as fastapi_app


def inspect_raw_email(raw_email: str) -> str:
    if not raw_email or not raw_email.strip():
        return "Paste raw email text or .eml source above."
    result = run_analysis(raw_email.encode("utf-8", errors="replace"), trace_redirects=False)
    return json.dumps(result, indent=2)


with gr.Blocks(title="Aegis — Email Forensics API") as demo:
    gr.Markdown(
        "# Aegis — Email Forensics API\n"
        "The FastAPI backend for the **Aegis** browser extension is running here.\n\n"
        "- Health check: `/health`\n"
        "- Analysis endpoint: `POST /analyze`"
    )
    with gr.Row():
        raw_input = gr.Textbox(
            label="Raw Email / .eml Source (Quick Test)",
            lines=8,
            placeholder="From: ...\nSubject: ...\n\n...",
        )
    run_btn = gr.Button("Analyze Email", variant="primary")
    output_box = gr.Code(label="Analysis Result (JSON)", language="json")
    run_btn.click(fn=inspect_raw_email, inputs=raw_input, outputs=output_box)


if __name__ == "__main__":
    init_nlp_model()
    demo.launch(server_name="0.0.0.0", prevent_thread_lock=True, ssr_mode=False)

    # Expose all FastAPI endpoints (/health, /analyze, /samples, etc.) at root
    for route in reversed(fastapi_app.routes):
        demo.app.router.routes.insert(0, route)

    threading.Event().wait()
