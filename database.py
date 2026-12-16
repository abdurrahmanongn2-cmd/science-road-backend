import os
import psycopg

def get_connection():
    database_url = os.getenv("DATABASE_URL")

    if database_url:
        return psycopg.connect(database_url)

    return psycopg.connect(
        "dbname=science_road user=abdurrahman"
    )