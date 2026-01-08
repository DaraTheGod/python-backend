from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from scanner import scan_website
from model import predict_with_explanation

class ScanRequest(BaseModel):
    url: str

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/scan")
def scan(data: ScanRequest):
    features = scan_website(data.url)
    
    # Check for validation error from scanner
    if features and "error" in features:
        return {
            "risk": "INVALID",
            "score": 0,
            "reasons": [f"❌ {features['error']}"]
        }
        
    return predict_with_explanation(features)
