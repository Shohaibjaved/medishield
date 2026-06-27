import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'dlp-healthcare-secret-key-2026')

    DB_HOST = os.getenv('DB_HOST', 'localhost')
    DB_PORT = int(os.getenv('DB_PORT', 3306))
    DB_USER = os.getenv('DB_USER', 'root')
    DB_PASSWORD = os.getenv('DB_PASSWORD', '')
    DB_NAME = os.getenv('DB_NAME', 'healthcare_dlp')

    VOLUME_WARN_THRESHOLD = int(os.getenv('VOLUME_WARN_THRESHOLD', 100))
    VOLUME_BLOCK_THRESHOLD = int(os.getenv('VOLUME_BLOCK_THRESHOLD', 500))
    VOLUME_SESSION_LIMIT = int(os.getenv('VOLUME_SESSION_LIMIT', 1000))

    RISK_WATCHLIST = int(os.getenv('RISK_WATCHLIST', 31))
    RISK_RESTRICTED = int(os.getenv('RISK_RESTRICTED', 61))
    RISK_SUSPENDED = int(os.getenv('RISK_SUSPENDED', 91))
