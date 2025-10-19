from fastapi import APIRouter, UploadFile, File, Form, HTTPException
from fastapi.responses import StreamingResponse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
import hashlib
import os
import io
from urllib.parse import quote # <-- ADD THIS IMPORT

router = APIRouter()

SALT = b'\x12\x34\x56\x78\x90\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10'
KEY_DERIVATION_ITERATIONS = 100_000

def derive_key(password: str) -> bytes:
    """Derives a 256-bit (32-byte) key from a password using PBKDF2."""
    return hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        SALT,
        KEY_DERIVATION_ITERATIONS,
        dklen=32
    )

@router.post("/encrypt", tags=["file-crypto"])
async def encrypt_file(
    file: UploadFile = File(...),
    password: str = Form(...)
):
    try:
        key = derive_key(password)
        iv = os.urandom(16)

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        
        padder = padding.PKCS7(algorithms.AES.block_size).padder()

        file_content = await file.read()
        padded_data = padder.update(file_content) + padder.finalize()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()

        encrypted_data = iv + ciphertext
        
        # --- CRITICAL FIX FOR FILENAME ENCODING ---
        original_filename = file.filename
        safe_filename = quote(f"encrypted_{original_filename}")
        headers = {
            "Content-Disposition": f"attachment; filename*=UTF-8''{safe_filename}"
        }
        # --------------------------------------------

        return StreamingResponse(
            io.BytesIO(encrypted_data),
            media_type="application/octet-stream",
            headers=headers
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Encryption failed: {str(e)}")


@router.post("/decrypt", tags=["file-crypto"])
async def decrypt_file(
    file: UploadFile = File(...),
    password: str = Form(...)
):
    try:
        key = derive_key(password)
        encrypted_content = await file.read()

        if len(encrypted_content) < 16:
            raise HTTPException(status_code=400, detail="Invalid file: too short to contain an IV.")

        iv = encrypted_content[:16]
        ciphertext = encrypted_content[16:]

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        
        padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        
        unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
        plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()
        
        # --- CRITICAL FIX FOR FILENAME ENCODING ---
        decrypted_filename = file.filename.replace("encrypted_", "", 1) if file.filename and file.filename.startswith("encrypted_") else f"decrypted_{file.filename}"
        safe_filename = quote(decrypted_filename)
        headers = {
            "Content-Disposition": f"attachment; filename*=UTF-8''{safe_filename}"
        }
        # --------------------------------------------

        return StreamingResponse(
            io.BytesIO(plaintext),
            media_type="application/octet-stream",
            headers=headers
        )
    except ValueError:
        raise HTTPException(status_code=400, detail="Decryption failed. Check your password or file.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Decryption failed: {str(e)}")