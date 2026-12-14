from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from bson import ObjectId
from pymongo.errors import DuplicateKeyError
import re
from app.services.auth_service import hash_password, verify_password, create_token, validate_token

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

class Credentials(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=256)

@router.post("/register")
def register(payload: Credentials, request: Request):
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", payload.email):
        raise HTTPException(422, "Please provide a valid email address.")
    db = request.app.state.db
    email = payload.email.lower()
    if db.users.find_one({"email": email}):
        raise HTTPException(409, "An account with that email already exists.")
    try:
        result = db.users.insert_one({"email": email, "password_hash": hash_password(payload.password), "created_at": datetime.now(timezone.utc)})
    except DuplicateKeyError:
        raise HTTPException(409, "An account with that email already exists.")
    uid = str(result.inserted_id)
    return {"access_token": create_token(uid), "token_type": "bearer", "user": {"id": uid, "email": email}}

@router.post("/login")
def login(payload: Credentials, request: Request):
    user = request.app.state.db.users.find_one({"email": payload.email.lower()})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(401, "Invalid email or password.")
    uid = str(user["_id"])
    return {"access_token": create_token(uid), "token_type": "bearer", "user": {"id": uid, "email": user["email"]}}

def get_user_id(request: Request):
    # Header is read explicitly to keep the existing routes easy to call.
    authorization = request.headers.get("authorization", "")
    token = authorization[7:] if authorization.lower().startswith("bearer ") else ""
    uid = validate_token(token)
    if not uid or not ObjectId.is_valid(uid) or not request.app.state.db.users.find_one({"_id": ObjectId(uid)}):
        raise HTTPException(401, "Sign in to access this resource.", headers={"WWW-Authenticate": "Bearer"})
    return uid
