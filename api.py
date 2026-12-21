from fastapi import FastAPI
from pydantic import BaseModel
from scam_engine import analyze_text, level

app = FastAPI()

class Message(BaseModel):
    text: str

@app.post("/check")
def check(m: Message):
    score, reasons = analyze_text(m.text)
    verdict = {"High": "FAKE", "Medium": "SUSPICIOUS", "Low": "SAFE"}[level(score)]
    return {"verdict": verdict, "score": score, "reasons": reasons}
