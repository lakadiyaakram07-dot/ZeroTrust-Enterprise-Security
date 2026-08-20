from fastapi import FastAPI


app = FastAPI(
    title="Protected Enterprise Internal Service"
)


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "network_zone": "internal-secure-zone"
    }


@app.get("/internal/data")
def protected_data():
    return {
        "classification": "CONFIDENTIAL",
        "department": "Enterprise Security",
        "message": "Protected internal resource accessed successfully"
    }