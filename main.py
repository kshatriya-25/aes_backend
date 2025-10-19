#OM VIGHNHARTAYE NAMO NAMAH :
from fastapi import FastAPI 
from starlette.middleware.cors import CORSMiddleware

from app.api.healthcheck.status import router as healthRouter
from app.api.users.endpoints import router as user_Router
from app.api.auth.endpoints import router as auth_Router
from app.api.aes.endpoints import router as aes_Router
from app.api.file_crypto.endpoints import router as file_crypto_router



def include_routers(app):
    app.include_router(healthRouter)
    app.include_router(user_Router, prefix="/api/users")
    app.include_router(auth_Router, prefix="/api/auth") 
    app.include_router(aes_Router, prefix="/api/aes")
    app.include_router(file_crypto_router, prefix="/api/file-crypto")

    return



def start_application():
    app = FastAPI(docs_url="/api/docs")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  
        allow_credentials=True,
        allow_methods=["*"],  
        allow_headers=["*"], 
    )


    include_routers(app)

    return app

app = start_application()