
import os
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from psycopg.errors import UniqueViolation
from pwdlib import PasswordHash

from database import get_connection


# AYARLAR
load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY .env dosyasında tanımlanmamış!")

password_hash = PasswordHash.recommended()
security = HTTPBearer()

app = FastAPI(
    title="Science Road API",
    description="Bilim ve teknoloji topluluğunun backend sistemi",
    version="1.0.0"
)

# GITHUB PAGES ERİŞİM İZNİ
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://abdurrahmanongn2-cmd.github.io"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# VERİ MODELLERİ

class UserRegister(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=8)


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class PostCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    content: str
    category: str
    post_type: str = "discussion"


# JWT TOKEN OLUŞTURMA

def create_access_token(user_id: int):
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "exp": expire
    }

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


# GİRİŞ YAPAN KULLANICIYI DOĞRULAMA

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
            detail="Geçersiz veya süresi dolmuş token"
        )

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, username, email
                FROM users
                WHERE id = %s
                """,
                (user_id,)
            )
            user = cur.fetchone()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Kullanıcı bulunamadı"
        )

    return {
        "id": user[0],
        "username": user[1],
        "email": user[2]
    }


# ANA SAYFA

@app.get("/")
def home():
    return {
        "message": "Science Road API çalışıyor!"
    }


# SAĞLIK KONTROLÜ

@app.get("/health")
def health():
    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")

        return {
            "status": "healthy",
            "database": "connected"
        }

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Veritabanına bağlanılamıyor"
        )


# KATEGORİLER

@app.get("/categories")
def get_categories():
    return [
        "Yapay Zeka",
        "Bilgisayar Bilimleri",
        "Bilim ve Araştırma",
        "Teknoloji Haberleri",
        "Projeler ve Laboratuvar",
        "Topluluk"
    ]


# KULLANICI KAYDI

@app.post("/register")
def register(user: UserRegister):

    hashed_password = password_hash.hash(user.password)

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users
                    (username, email, password_hash)
                    VALUES (%s, %s, %s)
                    RETURNING id, username, email
                    """,
                    (
                        user.username,
                        user.email,
                        hashed_password
                    )
                )

                new_user = cur.fetchone()

        return {
            "message": "Kayıt başarılı",
            "user": {
                "id": new_user[0],
                "username": new_user[1],
                "email": new_user[2]
            }
        }

    except UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="Bu kullanıcı adı veya e-posta zaten kayıtlı"
        )


# KULLANICI GİRİŞİ

@app.post("/login")
def login(user: UserLogin):

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, username, email, password_hash
                FROM users
                WHERE email = %s
                """,
                (user.email,)
            )

            db_user = cur.fetchone()

    if not db_user:
        raise HTTPException(
            status_code=401,
            detail="E-posta veya şifre hatalı"
        )

    if not password_hash.verify(user.password, db_user[3]):
        raise HTTPException(
            status_code=401,
            detail="E-posta veya şifre hatalı"
        )

    token = create_access_token(db_user[0])

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": db_user[0],
            "username": db_user[1],
            "email": db_user[2]
        }
    }


# KULLANICI BİLGİSİ
# E-posta ve özel bilgiler herkese açık gösterilmez.

@app.get("/users")
def get_users():
    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, username, created_at
                FROM users
                ORDER BY id DESC
                """
            )
            users = cur.fetchall()

    return [
        {
            "id": user[0],
            "username": user[1],
            "created_at": user[2]
        }
        for user in users
    ]


# GÖNDERİ OLUŞTURMA

@app.post("/posts")
def create_post(
    post: PostCreate,
    current_user: dict = Depends(get_current_user)
):

    with get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO posts
                (user_id, title, content, category, post_type)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, title, content, category,
                          post_type, created_at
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

    return {
        "message": "Gönderi oluşturuldu",
        "post": {
            "id": new_post[0],
            "title": new_post[1],
            "content": new_post[2],
            "category": new_post[3],
            "post_type": new_post[4],
            "created_at": new_post[5],
            "username": current_user["username"]
        }
    }


# GÖNDERİLERİ LİSTELEME

@app.get("/posts")
def get_posts():

    with get_connection() as conn:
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

    return [
        {
            "id": post[0],
            "title": post[1],
            "content": post[2],
            "category": post[3],
            "post_type": post[4],
            "created_at": post[5],
            "username": post[6]
        }
        for post in posts
    ]
