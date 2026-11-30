"""
profile_handler.py — GET/PATCH /profile and PATCH /account (Lambda "profile-handler", deployed as lambda_function.py).

Until 30 Nov 2026 this Lambda only existed as deployed code; it is kept in the repo from now on.

First and last name are required for everyone (Stefan, 25 Nov 2026): a PATCH /profile that would leave either empty is
refused, and full_name (shown by older screens) is kept in step as "first last", also on users.full_name so the team
list shows the name. Existing profiles without a name keep working; the app asks for the name after sign-in.
"""
import base64
import json
import logging
import os
import re

import boto3
import psycopg2

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, PATCH, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
}

ALLOWED_FIELDS = {
    "first_name", "last_name", "title", "phone", "sex",
    "date_of_birth", "place_of_birth", "nationality", "language", "avatar_data",
}
PROFILE_KEYS = ["first_name", "last_name", "full_name", "title", "phone", "sex", "date_of_birth",
                "place_of_birth", "nationality", "language", "avatar_data"]
_NAME_BAD = re.compile(r"[<>\x00-\x1f\x7f]")


def clean_name(value, label):
    """A first or last name as typed: trimmed, 1-100 characters, at least one letter, no markup."""
    v = " ".join(str(value or "").split())
    if not v:
        return None, f"{label} is required"
    if len(v) > 100 or _NAME_BAD.search(v) or not any(ch.isalpha() for ch in v):
        return None, f"{label} must be 1-100 characters and contain letters"
    return v, None


def get_db_connection():
    client = boto3.client("secretsmanager", region_name="eu-west-1")
    secret = json.loads(client.get_secret_value(SecretId="cspm/database/credentials")["SecretString"])
    return psycopg2.connect(
        host=secret["host"], port=secret.get("port", 5432), dbname=secret["database"],
        user=secret["username"], password=secret["password"], sslmode="require", connect_timeout=10,
    )


USER_POOL_ID = os.environ.get("COGNITO_USER_POOL_ID", "eu-west-1_mHQf9RNTc")


def _issued_by_our_pool(token):
    """cognito-idp:GetUser accepts a valid access token from ANY user pool, and anyone can create a pool and give
    themselves any email. The token must come from the Niagaros pool (same rule as tenant_auth)."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except Exception:
        return False
    return (claims.get("iss") == f"https://cognito-idp.{USER_POOL_ID.split('_')[0]}.amazonaws.com/{USER_POOL_ID}"
            and claims.get("token_use") == "access")


def get_authenticated_email(event):
    headers = event.get("headers") or {}
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token or not _issued_by_our_pool(token):
        return None
    try:
        resp = boto3.client("cognito-idp", region_name="eu-west-1").get_user(AccessToken=token)
        attrs = {a["Name"]: a["Value"] for a in resp["UserAttributes"]}
    except Exception:
        return None
    return attrs.get("email")


def ok(body):
    return {"statusCode": 200, "headers": {**CORS, "Content-Type": "application/json"}, "body": json.dumps(body, default=str)}


def err(status, msg):
    return {"statusCode": status, "headers": {**CORS, "Content-Type": "application/json"}, "body": json.dumps({"error": msg})}


def read_profile(cur, email):
    cur.execute(f"SELECT {', '.join(PROFILE_KEYS)} FROM user_profiles WHERE email = %s", (email,))
    row = cur.fetchone()
    profile = dict(zip(PROFILE_KEYS, row)) if row else {}
    profile["email"] = email
    if profile.get("date_of_birth"):
        profile["date_of_birth"] = str(profile["date_of_birth"])
    profile["name_required"] = not (profile.get("first_name") and profile.get("last_name"))
    return profile


def update_profile(cur, email, body):
    """Returns an error message, or None after the update."""
    updates = {k: v for k, v in body.items() if k in ALLOWED_FIELDS}
    if "first_name" not in updates and "last_name" not in updates and str(body.get("full_name") or "").strip():
        # Older app versions still send one full_name field: the first word is the first name, the rest the last name.
        parts = str(body["full_name"]).split(None, 1)
        updates["first_name"], updates["last_name"] = parts[0], (parts[1] if len(parts) > 1 else "")
    if not updates:
        return "No valid fields provided"
    cur.execute("SELECT id, first_name, last_name FROM user_profiles WHERE email = %s", (email,))
    existing = cur.fetchone()
    # Names are required: validate what the profile will hold after this update, not only what was sent.
    first_in = updates["first_name"] if "first_name" in updates else (existing[1] if existing else None)
    last_in = updates["last_name"] if "last_name" in updates else (existing[2] if existing else None)
    first, problem = clean_name(first_in, "First name")
    if problem:
        return problem
    last, problem = clean_name(last_in, "Last name")
    if problem:
        return problem
    updates["first_name"], updates["last_name"] = first, last
    updates["full_name"] = f"{first} {last}"
    if existing:
        set_clause = ", ".join(f"{k} = %s" for k in updates)
        cur.execute(f"UPDATE user_profiles SET {set_clause}, updated_at = NOW() WHERE email = %s", [*updates.values(), email])
    else:
        cols = ["email", *updates.keys()]
        cur.execute(f"INSERT INTO user_profiles ({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})",
                    [email, *updates.values()])
    cur.execute("UPDATE users SET full_name = %s WHERE lower(email) = lower(%s)", (updates["full_name"], email))
    return None


def lambda_handler(event, context):
    rc = event.get("requestContext", {})
    method = rc.get("http", {}).get("method") or event.get("httpMethod", "")
    raw_path = event.get("rawPath") or event.get("path", "")
    path = raw_path[len("/default"):] if raw_path.startswith("/default/") else raw_path

    if method == "OPTIONS":
        return {"statusCode": 200, "headers": CORS, "body": ""}

    email = get_authenticated_email(event)
    if not email:
        return err(401, "Unauthorized")

    conn = None
    try:
        conn = get_db_connection()

        if path == "/profile" and method == "GET":
            with conn.cursor() as cur:
                return ok(read_profile(cur, email))

        if path == "/profile" and method == "PATCH":
            try:
                body = json.loads(event.get("body") or "{}")
            except (TypeError, ValueError):
                return err(400, "Invalid request")
            if not isinstance(body, dict):
                return err(400, "Invalid request")
            with conn.cursor() as cur:
                problem = update_profile(cur, email, body)
                if problem:
                    conn.rollback()
                    return err(400, problem)
            conn.commit()
            return ok({"ok": True})

        if path == "/account" and method == "PATCH":
            try:
                body = json.loads(event.get("body") or "{}")
            except (TypeError, ValueError):
                return err(400, "Invalid request")
            company_name = (body.get("company_name") or "").strip() if isinstance(body, dict) else ""
            if not company_name:
                return err(400, "company_name is required")
            with conn.cursor() as cur:
                cur.execute("UPDATE cloud_accounts SET account_name = %s WHERE owner_email = %s", (company_name, email))
            conn.commit()
            return ok({"ok": True})

        return err(404, "Not found")

    except Exception:
        logger.exception("profile handler failed")
        return err(500, "Something went wrong. Please try again.")
    finally:
        if conn:
            try:
                conn.close()
            except Exception:
                pass
