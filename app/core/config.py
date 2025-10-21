# OM VIGHNHARTAYE NAMO NAMAH :

import os
from dotenv import load_dotenv
from pathlib import Path

env_path = Path(__file__).resolve().parent.parent.parent / '.env'

if env_path.exists():
    load_dotenv(dotenv_path=env_path)
else:
    print("Warning: .env file not found. Environment variables may not be loaded.")

class Settings:

    PROJECT_NAME : str = "ENWISE"
    PROJECT_VERSION = "0.0.1"
    
    APP_ENV = os.getenv("APP_ENV")
    
    UPLOAD_BASE_DIR = "uploads"  
    LOGO_DIR = os.path.join(UPLOAD_BASE_DIR, "logos")  
    DOCUMENT_DIR = os.path.join(UPLOAD_BASE_DIR, "documents")  

    THUMBNAIL_DIR = "uploads/logo_imgs"
    SITE_DOCUMENT_DIR = "uploads/site_documents"
 
    DB_USER : str = os.getenv("DB_USER")
    DB_PASSWORD = os.getenv("DB_PASSWORD")
    DB_HOST : str = os.getenv("DB_HOST")
    DB_PORT : str = os.getenv("DB_PORT",5432)
    DB_NAME : str = os.getenv("DB_NAME")
    DATABASE_URL = f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
    
    ACCESS_TOKEN_EXPIRE_MINUTES = 90
    REFRESH_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7 
    ALGORITHM : str = os.getenv('ALGORITHM', 'HS256')
    JWT_SECRET_KEY : str = os.getenv('JWT_SECRET_KEY')
    JWT_REFRESH_SECRET_KEY : str = os.getenv('JWT_REFRESH_SECRET_KEY')
settings = Settings()