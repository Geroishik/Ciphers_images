import numpy as np
import os
from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad, unpad


class StreamCipher:

    def __init__(self, key):
        self.key = key.encode('utf-8') if isinstance(key, str) else key

    def _init_rc4(self, key_iv):
        S = list(range(256))
        j = 0

        key_bytes = [b for b in key_iv]
        key_length = len(key_bytes)

        for i in range(256):
            j = (j + S[i] + key_bytes[i % key_length]) % 256
            S[i], S[j] = S[j], S[i]

        return S, 0, 0

    def _generate_keystream_rc4(self, length, iv):
        key_iv = self.key + iv
        S, i, j = self._init_rc4(key_iv)

        keystream = bytearray(length)
        for idx in range(length):
            i = (i + 1) % 256
            j = (j + S[i]) % 256
            S[i], S[j] = S[j], S[i]
            keystream[idx] = S[(S[i] + S[j]) % 256]

        return bytes(keystream)

    def encrypt(self, img, iv=None):
        if iv is None:
            iv = os.urandom(16)

        img_bytes = img.tobytes()

        keystream = self._generate_keystream_rc4(len(img_bytes), iv)

        img_array = np.frombuffer(img_bytes, dtype=np.uint8)
        keystream_array = np.frombuffer(keystream, dtype=np.uint8)
        encrypted_array = np.bitwise_xor(img_array, keystream_array)

        encrypted_img = encrypted_array.reshape(img.shape)

        return encrypted_img, iv

    def decrypt(self, img, iv):
        return self.encrypt(img, iv)[0]


class AESCipher:

    def __init__(self, key, mode='ecb'):
        self.key = key.encode('utf-8') if isinstance(key, str) else key
        self.mode = mode

        # Дополняем ключ до нужной длины (16, 24, или 32 байта)
        key_len = len(self.key)
        if key_len <= 16:
            self.key = self.key.ljust(16, b'\x00')
        elif key_len <= 24:
            self.key = self.key.ljust(24, b'\x00')
        else:
            self.key = self.key.ljust(32, b'\x00')

    def encrypt(self, img, iv=None):
        img_bytes = img.tobytes()

        if self.mode == 'ecb':
            cipher = AES.new(self.key, AES.MODE_ECB)
            img_bytes = pad(img_bytes, AES.block_size)
            encrypted_bytes = cipher.encrypt(img_bytes)
            return encrypted_bytes

        elif self.mode == 'cbc':
            if iv is None:
                iv = os.urandom(16)
            cipher = AES.new(self.key, AES.MODE_CBC, iv)
            img_bytes = pad(img_bytes, AES.block_size)
            encrypted_bytes = iv + cipher.encrypt(img_bytes)
            return encrypted_bytes

        elif self.mode == 'ctr':
            if iv is None:
                iv = os.urandom(8)
            cipher = AES.new(self.key, AES.MODE_CTR, nonce=iv)
            encrypted_bytes = iv + cipher.encrypt(img_bytes)
            return encrypted_bytes

    def decrypt(self, encrypted_data, original_shape):
        if self.mode == 'ecb':
            cipher = AES.new(self.key, AES.MODE_ECB)
            decrypted_bytes = cipher.decrypt(encrypted_data)
            decrypted_bytes = unpad(decrypted_bytes, AES.block_size)
            decrypted_img = np.frombuffer(decrypted_bytes, dtype=np.uint8)
            return decrypted_img.reshape(original_shape)

        elif self.mode == 'cbc':
            iv = encrypted_data[:16]
            cipher = AES.new(self.key, AES.MODE_CBC, iv)
            decrypted_bytes = cipher.decrypt(encrypted_data[16:])
            decrypted_bytes = unpad(decrypted_bytes, AES.block_size)
            decrypted_img = np.frombuffer(decrypted_bytes, dtype=np.uint8)
            return decrypted_img.reshape(original_shape)

        elif self.mode == 'ctr':
            nonce = encrypted_data[:8]
            cipher = AES.new(self.key, AES.MODE_CTR, nonce=nonce)
            decrypted_bytes = cipher.decrypt(encrypted_data[8:])
            decrypted_img = np.frombuffer(decrypted_bytes, dtype=np.uint8)
            return decrypted_img.reshape(original_shape)