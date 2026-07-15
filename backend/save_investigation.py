"""
Save Investigation API - Receives investigation data from n8n and saves to PostgreSQL
Run: uvicorn save_investigation:app --host 0.0.0.0 --port 8001
"""
import os
import json
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
from datetime import datetime
import asyncpg

app = FastAPI(title="Save Investigation API")

# PostgreSQL connection
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://postgres:postgres123@n8n-postgres:5432/phishing_analysis")

pool = None

@app.on_event("startup")
async def startup():
    global pool
    pool = await asyncpg.create_pool(DATABASE_URL, ssl=False)
    # Ensure table exists
    async with pool.acquire() as conn:
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id SERIAL PRIMARY KEY,
                sender_email TEXT,
                recipient_email TEXT,
                subject TEXT,
                verdict TEXT,
                risk_score INT,
                mitre_techniques JSONB,
                iocs JSONB,
                ai_summary TEXT,
                report_path TEXT,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )
        """)

@app.on_event("shutdown")
async def shutdown():
    global pool
    if pool:
        await pool.close()

class InvestigationIn(BaseModel):
    sender_email: str
    recipient_email: str
    subject: str
    verdict: str
    risk_score: int
    mitre_techniques: List[Dict[str, Any]]
    iocs: Dict[str, Any]
    ai_summary: str
    report_path: str
    created_at: Optional[str] = None

class InvestigationOut(BaseModel):
    id: int
    message: str

@app.post("/save-investigation", response_model=InvestigationOut)
async def save_investigation(data: InvestigationIn):
    async with pool.acquire() as conn:
        row = await conn.fetchrow("""
            INSERT INTO investigations (sender_email, recipient_email, subject, verdict, risk_score, 
                                        mitre_techniques, iocs, ai_summary, report_path, created_at)
            VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9, $10)
            RETURNING id
        """, 
            data.sender_email,
            data.recipient_email,
            data.subject,
            data.verdict,
            data.risk_score,
            json.dumps(data.mitre_techniques),
            json.dumps(data.iocs),
            data.ai_summary,
            data.report_path,
            datetime.fromisoformat(data.created_at.replace('Z', '+00:00')) if data.created_at else datetime.utcnow()
        )
        return InvestigationOut(id=row['id'], message="Investigation saved successfully")

@app.get("/health")
async def health():
    return {"status": "ok"}