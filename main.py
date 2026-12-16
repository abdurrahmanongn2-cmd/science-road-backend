
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from psycopg.errors import UniqueViolation
from pwdlib import PasswordHash

from database import get_connection

from dotenv import load_dotenv
import os
# AYARLAR
SECRET_KEY = "science-road-gizli-anahtar-2026"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

password_hash = PasswordHash.recommended()
security = HTTPBearer()

app = FastAPI(
    title="Science Road API",
    description="Bilim ve teknoloji topluluğunun backend sistemi",
    version="1.0.0"
)


# VERİ MODELLERİ
class UserRegister(BaseModel):
    username: str
    email: EmailStr
    password: str


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class PostCreate(BaseModel):
    title: str
    content: str
    category: str
    post_type: str = "discussion"


# KULLANICI DOĞRULAMA
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        user_id = int(payload["sub"])

    except (jwt.InvalidTokenError, KeyError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Token geçersiz veya süresi dolmuş."
        )

    conn = get_connection()

    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, username, email FROM users WHERE id = %s",
                (user_id,)
            )
            user = cur.fetchone()

        if user is None:
            raise HTTPException(
                status_code=401,
                detail="Kullanıcı bulunamadı."
            )

        return {
            "id": user[0],
            "username": user[1],
            "email": user[2]
        }

    finally:
        conn.close()


# ANA SAYFA
@app.get("/")
def home():
    return {
        "message": "Science Road API'ye hoş geldin!",
        "status": "active"
    }


# SAĞLIK KONTROLÜ
@app.get("/health")
def health():
    return {
        "status": "healthy",
        "time": datetime.now(timezone.utc).isoformat()
    }


# KATEGORİLER
@app.get("/categories")
def categories():
    return {
        "categories": [
            "Yapay Zeka",
            "Bilgisayar Bilimleri",
            "Bilim ve Araştırma",
            "Projeler",
            "Topluluk"
        ]
    }


# KULLANICILAR
@app.get("/users")
def get_users():
    conn = get_connection()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, username, email, created_at
                FROM users
                ORDER BY id
                """
            )
            users = cur.fetchall()

        return {
            "users": [
                {
                    "id": u[0],
                    "username": u[1],
                    "email": u[2],
                    "created_at": u[3].isoformat() if u[3] else None
                }
                for u in users
            ]
        }

    finally:
        conn.close()


# KAYIT
@app.post("/register")
def register(user: UserRegister):

    if len(user.password) < 8:
        raise HTTPException(
            status_code=400,
            detail="Şifre en az 8 karakter olmalı."
        )

    hashed_password = password_hash.hash(user.password)
    conn = get_connection()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO users (username, email, password_hash)
                VALUES (%s, %s, %s)
                RETURNING id, username, email, created_at
                """,
                (user.username, user.email, hashed_password)
            )

            new_user = cur.fetchone()

        conn.commit()

        return {
            "message": "Kayıt başarılı!",
            "user": {
                "id": new_user[0],
                "username": new_user[1],
                "email": new_user[2],
                "created_at": new_user[3].isoformat()
            }
        }

    except UniqueViolation:
        conn.rollback()
        raise HTTPException(
            status_code=409,
            detail="Bu kullanıcı adı veya e-posta zaten kayıtlı."
        )

    finally:
        conn.close()


# GİRİŞ VE TOKEN OLUŞTURMA
@app.post("/login")
def login(user: UserLogin):

    conn = get_connection()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, username, email, password_hash
                FROM users
                WHERE email = %s
                """,
                (user.email,)
            )

            existing_user = cur.fetchone()

        if existing_user is None:
            raise HTTPException(
                status_code=401,
                detail="E-posta veya şifre hatalı."
            )

        if not password_hash.verify(
            user.password,
            existing_user[3]
        ):
            raise HTTPException(
                status_code=401,
                detail="E-posta veya şifre hatalı."
            )

        expire = datetime.now(timezone.utc) + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )

        token = jwt.encode(
            {
                "sub": str(existing_user[0]),
                "exp": expire
            },
            SECRET_KEY,
            algorithm=ALGORITHM
        )

        return {
            "message": "Giriş başarılı!",
            "access_token": token,
            "token_type": "bearer",
            "user": {
                "id": existing_user[0],
                "username": existing_user[1],
                "email": existing_user[2]
            }
        }

    finally:
        conn.close()


# GÖNDERİ OLUŞTURMA
@app.post("/posts")
def create_post(
    post: PostCreate,
    current_user: dict = Depends(get_current_user)
):

    if not post.title.strip() or not post.content.strip():
        raise HTTPException(
            status_code=400,
            detail="Başlık ve içerik boş olamaz."
        )

    conn = get_connection()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO posts
                (user_id, title, content, category, post_type)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, title, content, category, post_type, created_at
                """,
                (
                    current_user["id"],
                    post.title,
                    post.content,
                    post.category,
                    post.post_type
                )
            )

            new_post = cur.fetchone()

        conn.commit()

        return {
            "message": "Gönderi oluşturuldu!",
            "post": {
                "id": new_post[0],
                "title": new_post[1],
                "content": new_post[2],
                "category": new_post[3],
                "post_type": new_post[4],
                "created_at": new_post[5].isoformat()
            }
        }

    finally:
        conn.close()


# GÖNDERİLERİ LİSTELEME
@app.get("/posts")
def get_posts():

    conn = get_connection()

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    posts.id,
                    posts.title,
                    posts.content,
                    posts.category,
                    posts.post_type,
                    posts.created_at,
                    users.username
                FROM posts
                JOIN users ON posts.user_id = users.id
                ORDER BY posts.created_at DESC
                """
            )

            posts = cur.fetchall()

        return {
            "posts": [
                {
                    "id": p[0],
                    "title": p[1],
                    "content": p[2],
                    "category": p[3],
                    "post_type": p[4],
                    "created_at": p[5].isoformat(),
                    "username": p[6]
                }
                for p in posts
            ]
        }

    finally:
        conn.close()
