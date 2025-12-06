import struct

# --- Part 1: SHA-256 implementation (supports state injection) ---
class SHA256:
    def __init__(self):
        self._h = (
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        )
        self._k = (
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
            0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
            0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
            0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
            0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
            0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
            0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
            0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        )
        self._message = b""
        self._counter = 0

    def _rotr(self, x, y):
        return ((x >> y) | (x << (32 - y))) & 0xFFFFFFFF

    def _process_chunk(self, chunk):
        w = [0] * 64
        w[0:16] = struct.unpack("!16L", chunk)
        for i in range(16, 64):
            s0 = self._rotr(w[i-15], 7) ^ self._rotr(w[i-15], 18) ^ (w[i-15] >> 3)
            s1 = self._rotr(w[i-2], 17) ^ self._rotr(w[i-2], 19) ^ (w[i-2] >> 10)
            w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF

        a, b, c, d, e, f, g, h = self._h

        for i in range(64):
            s1 = self._rotr(e, 6) ^ self._rotr(e, 11) ^ self._rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h + s1 + ch + self._k[i] + w[i]) & 0xFFFFFFFF
            s0 = self._rotr(a, 2) ^ self._rotr(a, 13) ^ self._rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (s0 + maj) & 0xFFFFFFFF

            h = g
            g = f
            f = e
            e = (d + temp1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xFFFFFFFF

        self._h = (
            (self._h[0] + a) & 0xFFFFFFFF, (self._h[1] + b) & 0xFFFFFFFF,
            (self._h[2] + c) & 0xFFFFFFFF, (self._h[3] + d) & 0xFFFFFFFF,
            (self._h[4] + e) & 0xFFFFFFFF, (self._h[5] + f) & 0xFFFFFFFF,
            (self._h[6] + g) & 0xFFFFFFFF, (self._h[7] + h) & 0xFFFFFFFF,
        )

    def update(self, m):
        self._message += m
        self._counter += len(m)
        while len(self._message) >= 64:
            self._process_chunk(self._message[:64])
            self._message = self._message[64:]

    def digest(self):
        # Standard padding
        length = self._counter * 8
        message = self._message + b"\x80"
        while (len(message) * 8 + 64) % 512 != 0:
            message += b"\x00"
        message += struct.pack("!Q", length)
        # Process remaining blocks
        temp_h = self._h  # backup state
        while len(message) >= 64:
            self._process_chunk(message[:64])
            message = message[64:]
        
        digest = struct.pack("!8L", *self._h)
        self._h = temp_h  # restore state so object remains reusable
        return digest.hex()

    # --- enable state restoration (for length extension) ---
    def set_state(self, hex_hash, length_of_previous_data):
        """Restore internal state from an existing hex digest."""
        # convert hex digest to eight 32-bit registers
        digest_bin = bytes.fromhex(hex_hash)
        self._h = struct.unpack("!8L", digest_bin)
        
        # 2. Đặt bộ đếm độ dài giả (để padding lần sau tính đúng)
        # set counter to total bytes processed so far
        self._counter = length_of_previous_data
        self._message = b""  # reset buffer

# Hàm tính Padding thủ công (để Attacker giả lập)
def calculate_padding(msg_len):
    # Return SHA-256 padding for given message byte length
    # starts with 0x80, followed by zeros, then 64-bit big-endian length
    padding = b"\x80"
    total_len = msg_len + 1 # +1 byte 0x80
    while (total_len + 8) % 64 != 0:
        padding += b"\x00"
        total_len += 1
    # Thêm độ dài gốc (theo bit) vào cuối (Big Endian)
    padding += struct.pack("!Q", msg_len * 8)
    return padding


# --- Part 2: Demo of length-extension attack ---

# Server setup (attacker does not know `SECRET_KEY`)
SECRET_KEY = b"SecretKey123"
print(f"[Server] Secret Key Length: {len(SECRET_KEY)}")

def server_sign(msg):
    """Sign as SHA256(KEY || msg)."""
    hasher = SHA256()
    hasher.update(SECRET_KEY + msg)
    return hasher.digest()

def server_verify(msg, signature):
    """Return True if signature matches server's signing."""
    return server_sign(msg) == signature


# Example context
original_msg = b"user=admin&role=user"
print(f"\n[Normal User] Request: {original_msg}")
original_sig = server_sign(original_msg)
print(f"[Normal User] Signature: {original_sig}")
print(f"[Server] Verify Original: {server_verify(original_msg, original_sig)}")


# Attacker wants to append this extension without knowing the key
extension = b"&role=superuser"

print(f"\n--- ATTACK STARTING (Length Extension) ---")
print(f"[Attacker] I want to append: {extension}")
print(f"[Attacker] I have Original Hash: {original_sig}")

# Guess key length and compute glue padding used by the server
key_len_guess = len(SECRET_KEY)
total_len_original = key_len_guess + len(original_msg)
glue_padding = calculate_padding(total_len_original)
print(f"[Attacker] Calculated Glue Padding (Hex): {glue_padding.hex()}")

# Construct forged message (attacker sends msg||padding||extension)
forged_msg = original_msg + glue_padding + extension

# Restore internal state from original digest and continue hashing
attacker_hasher = SHA256()
len_processed = total_len_original + len(glue_padding)
attacker_hasher.set_state(original_sig, len_processed)
attacker_hasher.update(extension)
forged_sig = attacker_hasher.digest()

print(f"[Attacker] Forged Signature: {forged_sig}")
print(f"[Attacker] Forged Message: {forged_msg}")

# Verify on server
print(f"\n--- VERIFICATION ON SERVER ---")
is_valid = server_verify(forged_msg, forged_sig)
if is_valid:
    print(f"[Server] RESULT: ACCEPTED! (Attack Successful)")
    print(f"The server thinks '{forged_msg}' is validly signed!")
else:
    print(f"[Server] RESULT: REJECTED.")