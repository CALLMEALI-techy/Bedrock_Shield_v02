import os

from fastapi import FastAPI

from core.evidence_gate import evaluate_evidence_gate

app = FastAPI(title="Bedrock Shield v2.1")


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/evaluate")
def evaluate(body: dict) -> dict:
    return evaluate_evidence_gate(body)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
