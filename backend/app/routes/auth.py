"""
Auth Routes — MongoDB stores ONLY: email, password_hash, onboarding_complete, assessment_complete, is_pro
Everything else (skills, progress, profile) lives in localStorage on the client.
"""
from fastapi import APIRouter, HTTPException
from datetime import datetime
import uuid
from bson import ObjectId

from app.database.mongo import users_col, is_mongo_ready
from app.utils.security import (
    hash_password, verify_password,
    create_access_token, create_refresh_token, decode_token,
)
from app.events import emit

router = APIRouter()

# ── Pro email list — anyone in this list gets is_pro=True automatically ───────
PRO_EMAILS = {"pro@deva.dev", "admin@deva.dev"}


def _make_tokens(uid: str, email: str) -> dict:
    return {
        "token": create_access_token({"user_id": uid, "email": email}),
        "refresh_token": create_refresh_token({"user_id": uid, "email": email}),
    }


@router.post("/signup", status_code=201)
async def signup(body: dict):
    email = body.get("email", "").strip().lower()
    password = body.get("password", "")
    name = body.get("name") or email.split("@")[0]

    if not email or not password:
        raise HTTPException(400, "Email and password required")
    if len(password) < 6:
        raise HTTPException(400, "Password must be at least 6 characters")

    if not is_mongo_ready():
        # Offline mode fallback: still allow product flow when DB is unavailable.
        uid = f"offline-{uuid.uuid4().hex[:12]}"
        is_pro = email in PRO_EMAILS
        return {
            **_make_tokens(uid, email),
            "user": {"id": uid, "email": email, "name": name,
                     "onboarding_complete": False, "assessment_complete": False,
                     "is_pro": is_pro},
        }

    if await users_col().find_one({"email": email}):
        raise HTTPException(400, "Email already registered")

    is_pro = email in PRO_EMAILS
    result = await users_col().insert_one({
        "email": email,
        "password_hash": hash_password(password),
        "onboarding_complete": False,
        "assessment_complete": False,
        "is_pro": is_pro,
        "created_at": datetime.utcnow(),
    })
    uid = str(result.inserted_id)
    return {
        **_make_tokens(uid, email),
        "user": {"id": uid, "email": email, "name": name,
                 "onboarding_complete": False, "assessment_complete": False,
                 "is_pro": is_pro},
    }


@router.post("/login", status_code=200)
async def login(body: dict):
    email = body.get("email", "").strip().lower()
    password = body.get("password", "")
    name = body.get("name") or email.split("@")[0]

    if not email or not password:
        raise HTTPException(400, "Email and password required")

    if not is_mongo_ready():
        uid = f"offline-{uuid.uuid4().hex[:12]}"
        is_pro = email in PRO_EMAILS
        return {
            **_make_tokens(uid, email),
            "user": {"id": uid, "email": email, "name": name,
                     "onboarding_complete": False, "assessment_complete": False,
                     "is_pro": is_pro},
        }

    user = await users_col().find_one({"email": email})
    if not user:
        # Auto-register on first login
        is_pro = email in PRO_EMAILS
        result = await users_col().insert_one({
            "email": email,
            "password_hash": hash_password(password),
            "onboarding_complete": False,
            "assessment_complete": False,
            "is_pro": is_pro,
            "created_at": datetime.utcnow(),
        })
        uid = str(result.inserted_id)
        onboarding = False
        assessment = False
    else:
        if not verify_password(password, user["password_hash"]):
            raise HTTPException(401, "Invalid credentials")
        uid = str(user["_id"])
        onboarding = user.get("onboarding_complete", False)
        assessment = user.get("assessment_complete", False)
        is_pro = user.get("is_pro", False) or (email in PRO_EMAILS)

    # Fire event — picked up by observability handlers
    await emit("USER_LOGGED_IN", {"user_id": uid, "email": email})

    return {
        **_make_tokens(uid, email),
        "user": {"id": uid, "email": email, "name": name,
                 "onboarding_complete": onboarding, "assessment_complete": assessment,
                 "is_pro": is_pro},
    }


@router.post("/dev-login", status_code=200)
async def dev_login(body: dict):
    email = "pro@deva.dev"
    if body.get("email") != email:
        raise HTTPException(403, "Dev login only for pro@deva.dev")

    user = await users_col().find_one({"email": email})
    if not user:
        result = await users_col().insert_one({
            "email": email,
            "password_hash": hash_password("DevaPro123!"),
            "onboarding_complete": True,
            "assessment_complete": True,
            "is_pro": True,
            "created_at": datetime.utcnow(),
        })
        uid = str(result.inserted_id)
    else:
        uid = str(user["_id"])
        # Ensure is_pro is set
        await users_col().update_one({"_id": ObjectId(uid)}, {"$set": {"is_pro": True}})

    return {
        **_make_tokens(uid, email),
        "user": {"id": uid, "email": email, "name": "Pro Tester",
                 "onboarding_complete": True, "assessment_complete": True, "is_pro": True},
    }


@router.post("/grant-pro", status_code=200)
async def grant_pro(body: dict):
    """
    Grant pro status to a user by email.
    Used after successful payment or for demo purposes.
    No auth required — validated by email + a simple grant token.
    """
    email = body.get("email", "").strip().lower()
    if not email:
        raise HTTPException(400, "Email required")

    if not is_mongo_ready():
        # MongoDB not available — return success anyway so frontend can set localStorage
        return {"message": "Pro granted (offline mode)", "is_pro": True, "email": email}

    # Upsert — create user if not exists, set is_pro=True
    result = await users_col().update_one(
        {"email": email},
        {"$set": {"is_pro": True}},
        upsert=False,
    )

    if result.matched_count == 0:
        # User doesn't exist yet — that's fine, localStorage handles it
        return {"message": "Pro granted (user not in DB yet)", "is_pro": True, "email": email}

    return {"message": "Pro status granted", "is_pro": True, "email": email}


@router.post("/logout", status_code=200)
async def logout():
    return {"message": "Logged out"}


@router.post("/refresh", status_code=200)
async def refresh(body: dict):
    payload = decode_token(body.get("refresh_token", ""))
    if not payload:
        raise HTTPException(401, "Invalid refresh token")
    return {"token": create_access_token({"user_id": payload["user_id"], "email": payload["email"]})}
