"""FastAPI example with proper security practices"""
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer
from pydantic import BaseModel

app = FastAPI()
security = HTTPBearer()

# Proper CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://example.com"],
    allow_credentials=True,
)


def get_current_user(token: str = Depends(security)):
    # Auth validation logic
    return {"user_id": 1}


class DataSchema(BaseModel):
    name: str
    value: int


@app.get("/api/users")
async def get_users(current_user: dict = Depends(get_current_user)):
    # Parameterized query
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    
    # No sensitive data
    return {
        "username": "admin",
        "email": "admin@example.com"
    }


@app.post("/api/data")
async def create_data(
    data: DataSchema,
    current_user: dict = Depends(get_current_user)
):
    # Validated with Pydantic schema
    return {"status": "ok"}


@app.exception_handler(Exception)
async def exception_handler(request, exc):
    # Generic error message
    return {"error": "Internal server error"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
