# backend/app/api/aes/endpoints.py

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Any
import traceback

router = APIRouter()

# --- AES Constants (S_BOX, INV_S_BOX, RCON) ---
S_BOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
INV_S_BOX = (
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
)
RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)

# --- Matrix Helper Functions (Column-Major) ---
def bytes_to_matrix(data: bytes) -> List[List[int]]:
    return [list(data[i:i+16:4]) for i in range(4)]

def matrix_to_hex_list(matrix: List[List[int]]) -> List[str]:
    # !--- THIS IS THE CRITICAL BUG FIX ---!
    # Transpose the matrix to get rows, then flatten. This converts the internal
    # column-major representation back to the standard linear byte order (0-15)
    # that the frontend expects for visualization.
    flat_list = [byte for row in zip(*matrix) for byte in row]
    return [f'{byte:02x}' for byte in flat_list]

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    padding_len = block_size - len(data) % block_size
    padding = bytes([padding_len]) * padding_len
    return data + padding

# --- Core AES transformation functions ---
def sub_bytes(state: List[List[int]]) -> List[List[int]]:
    return [[S_BOX[byte] for byte in col] for col in state]

def shift_rows(state: List[List[int]]) -> List[List[int]]:
    rows = [list(row) for row in zip(*state)]
    rows[1] = rows[1][1:] + rows[1][:1]
    rows[2] = rows[2][2:] + rows[2][:2]
    rows[3] = rows[3][3:] + rows[3][:3]
    return [list(col) for col in zip(*rows)]

def xtime(a: int) -> int:
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else (a << 1)

def mix_columns(state: List[List[int]]) -> List[List[int]]:
    new_state = [[0] * 4 for _ in range(4)]
    for c in range(4):
        s = state[c]
        new_state[c][0] = xtime(s[0]) ^ (xtime(s[1]) ^ s[1]) ^ s[2] ^ s[3]
        new_state[c][1] = s[0] ^ xtime(s[1]) ^ (xtime(s[2]) ^ s[2]) ^ s[3]
        new_state[c][2] = s[0] ^ s[1] ^ xtime(s[2]) ^ (xtime(s[3]) ^ s[3])
        new_state[c][3] = (xtime(s[0]) ^ s[0]) ^ s[1] ^ s[2] ^ xtime(s[3])
    return new_state

def add_round_key(state: List[List[int]], round_key: List[List[int]]) -> List[List[int]]:
    return [[state[c][r] ^ round_key[c][r] for r in range(4)] for c in range(4)]

def key_expansion(key: bytes) -> List[List[List[int]]]:
    key_symbols = list(key)
    key_schedule = [key_symbols[i:i+4] for i in range(0, 16, 4)]
    for i in range(4, 4 * 11):
        if i % 4 == 0:
            word = list(key_schedule[i-1])
            word = word[1:] + word[:1]
            word = [S_BOX[b] for b in word]
            word[0] ^= RCON[i//4]
            new_word = [key_schedule[i-4][j] ^ word[j] for j in range(4)]
            key_schedule.append(new_word)
        else:
            new_word = [key_schedule[i-4][j] ^ key_schedule[i-1][j] for j in range(4)]
            key_schedule.append(new_word)
    return [key_schedule[i:i+4] for i in range(0, len(key_schedule), 4)]

# --- Inverse AES transformation functions ---
def inv_sub_bytes(state: List[List[int]]) -> List[List[int]]:
    return [[INV_S_BOX[byte] for byte in col] for col in state]

def inv_shift_rows(state: List[List[int]]) -> List[List[int]]:
    rows = [list(row) for row in zip(*state)]
    rows[1] = rows[1][-1:] + rows[1][:-1]
    rows[2] = rows[2][-2:] + rows[2][:-2]
    rows[3] = rows[3][-3:] + rows[3][:-3]
    return [list(col) for col in zip(*rows)]

def gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        a = xtime(a)
        b >>= 1
    return p

def inv_mix_columns(state: List[List[int]]) -> List[List[int]]:
    new_state = [[0] * 4 for _ in range(4)]
    for c in range(4):
        s = state[c]
        new_state[c][0] = gmul(0x0e, s[0]) ^ gmul(0x0b, s[1]) ^ gmul(0x0d, s[2]) ^ gmul(0x09, s[3])
        new_state[c][1] = gmul(0x09, s[0]) ^ gmul(0x0e, s[1]) ^ gmul(0x0b, s[2]) ^ gmul(0x0d, s[3])
        new_state[c][2] = gmul(0x0d, s[0]) ^ gmul(0x09, s[1]) ^ gmul(0x0e, s[2]) ^ gmul(0x0b, s[3])
        new_state[c][3] = gmul(0x0b, s[0]) ^ gmul(0x0d, s[1]) ^ gmul(0x09, s[2]) ^ gmul(0x0e, s[3])
    return new_state

class AESEncryptRequest(BaseModel): plaintext: str; key: str
class AESDecryptRequest(BaseModel): ciphertext_hex: str; key: str

@router.post("/simulate", tags=["aes"])
def simulate_aes_encrypt(request: AESEncryptRequest) -> Dict[str, Any]:
    try:
        if len(request.key) != 16: raise HTTPException(status_code=400, detail="Key must be 16 characters.")
        if len(request.plaintext) > 16: raise HTTPException(status_code=400, detail="Plaintext cannot exceed 16 characters.")
        
        key_bytes = request.key.encode('utf-8')
        plaintext_bytes = request.plaintext.encode('utf-8')
        
        data_to_encrypt = plaintext_bytes if len(plaintext_bytes) == 16 else pkcs7_pad(plaintext_bytes)
        
        steps = []
        state_matrix = bytes_to_matrix(data_to_encrypt)
        steps.append({"step_name": "Initial State", "before": [], "after": matrix_to_hex_list(state_matrix), "explanation": "Plaintext (padded if needed) is loaded into the state matrix."})
        
        round_keys = key_expansion(key_bytes)
        
        before_ark_initial = list(map(list, state_matrix))
        state_matrix = add_round_key(state_matrix, round_keys[0])
        steps.append({"step_name": "Pre-Round: AddRoundKey", "before": matrix_to_hex_list(before_ark_initial), "after": matrix_to_hex_list(state_matrix), "explanation": "XORing state with the first round key."})
        
        for i in range(1, 10):
            before_sb = list(map(list, state_matrix)); state_matrix = sub_bytes(state_matrix); steps.append({"step_name": f"Round {i}: SubBytes", "before": matrix_to_hex_list(before_sb), "after": matrix_to_hex_list(state_matrix), "explanation": "Substitution using the S-Box."})
            before_sr = list(map(list, state_matrix)); state_matrix = shift_rows(state_matrix); steps.append({"step_name": f"Round {i}: ShiftRows", "before": matrix_to_hex_list(before_sr), "after": matrix_to_hex_list(state_matrix), "explanation": "Shifting rows."})
            before_mc = list(map(list, state_matrix)); state_matrix = mix_columns(state_matrix); steps.append({"step_name": f"Round {i}: MixColumns", "before": matrix_to_hex_list(before_mc), "after": matrix_to_hex_list(state_matrix), "explanation": "Mixing columns."})
            before_ark = list(map(list, state_matrix)); state_matrix = add_round_key(state_matrix, round_keys[i]); steps.append({"step_name": f"Round {i}: AddRoundKey", "before": matrix_to_hex_list(before_ark), "after": matrix_to_hex_list(state_matrix), "explanation": f"XORing with round key {i}."})

        before_sb_final = list(map(list, state_matrix)); state_matrix = sub_bytes(state_matrix); steps.append({"step_name": "Round 10: SubBytes", "before": matrix_to_hex_list(before_sb_final), "after": matrix_to_hex_list(state_matrix), "explanation": "Final SubBytes."})
        before_sr_final = list(map(list, state_matrix)); state_matrix = shift_rows(state_matrix); steps.append({"step_name": "Round 10: ShiftRows", "before": matrix_to_hex_list(before_sr_final), "after": matrix_to_hex_list(state_matrix), "explanation": "Final ShiftRows."})
        before_ark_final = list(map(list, state_matrix)); state_matrix = add_round_key(state_matrix, round_keys[10]); steps.append({"step_name": "Round 10: AddRoundKey", "before": matrix_to_hex_list(before_ark_final), "after": matrix_to_hex_list(state_matrix), "explanation": "Final AddRoundKey produces the ciphertext."})
        
        return {"steps": steps}
    except Exception as e: traceback.print_exc(); raise HTTPException(status_code=500, detail=str(e))

@router.post("/simulate-decrypt", tags=["aes"])
def simulate_aes_decrypt(request: AESDecryptRequest) -> Dict[str, Any]:
    try:
        if len(request.key) != 16: raise HTTPException(status_code=400, detail="Key must be 16 characters.")
        if len(request.ciphertext_hex) != 32: raise HTTPException(status_code=400, detail="Ciphertext must be a 32-character hex string.")

        key_bytes = request.key.encode('utf-8')
        ciphertext_bytes = bytes.fromhex(request.ciphertext_hex)
        steps = []
        state_matrix = bytes_to_matrix(ciphertext_bytes)
        steps.append({"step_name": "Initial State", "before": [], "after": matrix_to_hex_list(state_matrix), "explanation": "Ciphertext loaded into the state matrix."})
        
        round_keys = key_expansion(key_bytes)
        
        before_ark_initial = list(map(list, state_matrix))
        state_matrix = add_round_key(state_matrix, round_keys[10])
        steps.append({"step_name": "Pre-Round: AddRoundKey", "before": matrix_to_hex_list(before_ark_initial), "after": matrix_to_hex_list(state_matrix), "explanation": f"XORing with the last round key."})
        
        for i in range(9, 0, -1):
            before_isr = list(map(list, state_matrix)); state_matrix = inv_shift_rows(state_matrix); steps.append({"step_name": f"Round {i}: InvShiftRows", "before": matrix_to_hex_list(before_isr), "after": matrix_to_hex_list(state_matrix), "explanation": "Inverse shifting rows."})
            before_isb = list(map(list, state_matrix)); state_matrix = inv_sub_bytes(state_matrix); steps.append({"step_name": f"Round {i}: InvSubBytes", "before": matrix_to_hex_list(before_isb), "after": matrix_to_hex_list(state_matrix), "explanation": "Inverse substitution."})
            before_ark = list(map(list, state_matrix)); state_matrix = add_round_key(state_matrix, round_keys[i]); steps.append({"step_name": f"Round {i}: AddRoundKey", "before": matrix_to_hex_list(before_ark), "after": matrix_to_hex_list(state_matrix), "explanation": f"XORing with round key {i}."})
            before_imc = list(map(list, state_matrix)); state_matrix = inv_mix_columns(state_matrix); steps.append({"step_name": f"Round {i}: InvMixColumns", "before": matrix_to_hex_list(before_imc), "after": matrix_to_hex_list(state_matrix), "explanation": "Inverse mixing columns."})
        
        before_isr_final = list(map(list, state_matrix)); state_matrix = inv_shift_rows(state_matrix); steps.append({"step_name": "Final Round: InvShiftRows", "before": matrix_to_hex_list(before_isr_final), "after": matrix_to_hex_list(state_matrix), "explanation": "Final InvShiftRows."})
        before_isb_final = list(map(list, state_matrix)); state_matrix = inv_sub_bytes(state_matrix); steps.append({"step_name": "Final Round: InvSubBytes", "before": matrix_to_hex_list(before_isb_final), "after": matrix_to_hex_list(state_matrix), "explanation": "Final InvSubBytes."})
        before_ark_final = list(map(list, state_matrix)); state_matrix = add_round_key(state_matrix, round_keys[0]); steps.append({"step_name": "Final Round: AddRoundKey", "before": matrix_to_hex_list(before_ark_final), "after": matrix_to_hex_list(state_matrix), "explanation": "Final AddRoundKey reveals the plaintext."})
        
        return {"steps": steps}
    except Exception as e: traceback.print_exc(); raise HTTPException(status_code=500, detail=str(e))