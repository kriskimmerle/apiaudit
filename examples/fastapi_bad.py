"""FastAPI example with multiple security issues"""
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# AA002: Wildcard CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
)


# AA001: Missing authentication
@app.get("/api/users")
async def get_users():
    # AA005: SQL injection
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    
    # AA007: Sensitive data in response
    return {
        "username": "admin",
        "password": "admin123",
        "secret_key": "sk_live_123456"
    }


# AA001: No auth on POST
@app.post("/api/data")
async def create_data(data: dict):
    # No validation schema
    return {"status": "ok"}


@app.exception_handler(Exception)
async def exception_handler(request, exc):
    # AA009: Verbose error
    return {"error": str(exc), "traceback": exc.__traceback__}


if __name__ == "__main__":
    import uvicorn
    # AA003: Debug enabled
    uvicorn.run(app, debug=True)
