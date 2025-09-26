from flask import Flask, render_template, request, jsonify, send_file
import os
import base64
import string
import random
import hashlib
import numpy as np
import sympy as sp
from werkzeug.utils import secure_filename
import io
from math import gcd

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

class CipherUtils:
    @staticmethod
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = CipherUtils.extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    @staticmethod
    def mod_inverse(a, m):
        gcd, x, _ = CipherUtils.extended_gcd(a % m, m)
        if gcd != 1:
            return None
        return (x % m + m) % m

    @staticmethod
    def matrix_mod_inverse(matrix, mod):
        sym_matrix = sp.Matrix(matrix)
        try:
            inv = sym_matrix.inv_mod(mod)
            return np.array(inv).astype(int)
        except:
            return None

    @staticmethod
    def prepare_text(text):
        return ''.join(c.upper() for c in text if c.isalpha())

class ShiftCipher:
    def __init__(self, shift):
        self.shift = shift % 26

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            return bytes((b + self.shift) % 256 for b in plaintext)
        
        text = CipherUtils.prepare_text(plaintext)
        result = ""
        for char in text:
            result += chr((ord(char) - ord('A') + self.shift) % 26 + ord('A'))
        return result

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            return bytes((b - self.shift) % 256 for b in ciphertext)
        
        text = CipherUtils.prepare_text(ciphertext)
        result = ""
        for char in text:
            result += chr((ord(char) - ord('A') - self.shift) % 26 + ord('A'))
        return result


class SubstitutionCipher:
    def __init__(self, key):
        if len(key) != 26 or len(set(key)) != 26:
            raise ValueError("Key must be 26 unique characters")
        self.key = key.upper()
        self.alphabet = string.ascii_uppercase
        self.encrypt_map = str.maketrans(self.alphabet, self.key)
        self.decrypt_map = str.maketrans(self.key, self.alphabet)
        
        seed = int(hashlib.sha256(key.encode()).hexdigest(), 16)
        random.seed(seed)
        self.perm = list(range(256))
        random.shuffle(self.perm)
        self.inv_perm = [0] * 256
        for i, p in enumerate(self.perm):
            self.inv_perm[p] = i

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            return bytes(self.perm[b] for b in plaintext)

        text = CipherUtils.prepare_text(plaintext)
        return text.translate(self.encrypt_map)

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            return bytes(self.inv_perm[b] for b in ciphertext)
        
        text = CipherUtils.prepare_text(ciphertext)
        return text.translate(self.decrypt_map)


from math import gcd

class AffineCipher:
    def __init__(self, a, b):
        self.a = a
        self.b = b
        self.mod = 26
        if gcd(a, self.mod) != 1:
            raise ValueError("'a' must be coprime to 26")
        self.a_inv = CipherUtils.mod_inverse(a, self.mod)

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            mod = 256
            if gcd(self.a, mod) != 1:
                raise ValueError("'a' must be coprime to 256 for binary")
            return bytes((self.a * b + self.b) % mod for b in plaintext)

        text = CipherUtils.prepare_text(plaintext)
        result = ""
        for char in text:
            base = ord('A')
            result += chr((self.a * (ord(char) - base) + self.b) % self.mod + base)
        return result

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            mod = 256
            a_inv = CipherUtils.mod_inverse(self.a, mod)
            if a_inv is None:
                raise ValueError("No inverse for 'a' mod 256")
            return bytes((a_inv * (b - self.b)) % mod for b in ciphertext)

        text = CipherUtils.prepare_text(ciphertext)
        result = ""
        for char in text:
            base = ord('A')
            result += chr((self.a_inv * (ord(char) - base - self.b)) % self.mod + base)
        return result


class VigenereCipher:
    def __init__(self, key):
        self.key = CipherUtils.prepare_text(key)
        if not self.key:
            raise ValueError("Key must contain at least one alphabetic character")

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            key_bytes = [ord(c) - ord('A') for c in self.key]
            return bytes((b + key_bytes[i % len(key_bytes)]) % 256 for i, b in enumerate(plaintext))
        
        prepared_text = CipherUtils.prepare_text(plaintext)
        result = ""
        for i, char in enumerate(prepared_text):
            shift = ord(self.key[i % len(self.key)]) - ord('A')
            result += chr((ord(char) - ord('A') + shift) % 26 + ord('A'))
        return result

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            key_bytes = [ord(c) - ord('A') for c in self.key]
            return bytes((b - key_bytes[i % len(key_bytes)]) % 256 for i, b in enumerate(ciphertext))
        
        prepared_text = CipherUtils.prepare_text(ciphertext)
        result = ""
        for i, char in enumerate(prepared_text):
            shift = ord(self.key[i % len(self.key)]) - ord('A')
            result += chr((ord(char) - ord('A') - shift) % 26 + ord('A'))
        return result

class HillCipher:
    def __init__(self, key_matrix):
        self.key_matrix = np.array(key_matrix)
        self.size = self.key_matrix.shape[0]
        self.mod = 26
        self.key_inv = CipherUtils.matrix_mod_inverse(self.key_matrix, self.mod)
        if self.key_inv is None:
            raise ValueError("Key matrix is not invertible mod 26")

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            mod = 256
            key_inv_bin = CipherUtils.matrix_mod_inverse(self.key_matrix % mod, mod)
            if key_inv_bin is None:
                raise ValueError("Key matrix not invertible mod 256 for binary")
            result = bytearray()
            for i in range(0, len(plaintext), self.size):
                block = list(plaintext[i:i+self.size])
                while len(block) < self.size:
                    block.append(0)
                encrypted_block = np.dot(self.key_matrix, block) % mod
                result.extend(encrypted_block.astype(int))
            return bytes(result)
        
        prepared_text = CipherUtils.prepare_text(plaintext)
        while len(prepared_text) % self.size != 0:
            prepared_text += 'X'
        
        result = ""
        for i in range(0, len(prepared_text), self.size):
            block = [ord(c) - ord('A') for c in prepared_text[i:i+self.size]]
            encrypted_block = np.dot(self.key_matrix, block) % self.mod
            result += ''.join(chr(int(num) + ord('A')) for num in encrypted_block)
        return result

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            mod = 256
            key_inv_bin = CipherUtils.matrix_mod_inverse(self.key_matrix % mod, mod)
            result = bytearray()
            for i in range(0, len(ciphertext), self.size):
                block = list(ciphertext[i:i+self.size])
                decrypted_block = np.dot(key_inv_bin, block) % mod
                result.extend(decrypted_block.astype(int))
            return bytes(result)
        
        prepared_text = CipherUtils.prepare_text(ciphertext)
        result = ""
        for i in range(0, len(prepared_text), self.size):
            block = [ord(c) - ord('A') for c in prepared_text[i:i+self.size]]
            decrypted_block = np.dot(self.key_inv, block) % self.mod
            result += ''.join(chr(int(num) + ord('A')) for num in decrypted_block)
        return result.rstrip('X')

class PermutationCipher:
    def __init__(self, key):
        self.key = [int(x) - 1 for x in key.split()]
        self.block_size = len(self.key)
        self.inv_key = [0] * self.block_size
        for i, val in enumerate(self.key):
            self.inv_key[val] = i

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            result = bytearray()
            for i in range(0, len(plaintext), self.block_size):
                block = list(plaintext[i:i+self.block_size])
                while len(block) < self.block_size:
                    block.append(0)
                permuted_block = [block[self.key[j]] for j in range(self.block_size)]
                result.extend(permuted_block)
            return bytes(result)
        
        prepared_text = CipherUtils.prepare_text(plaintext)
        while len(prepared_text) % self.block_size != 0:
            prepared_text += 'X'
        
        result = ""
        for i in range(0, len(prepared_text), self.block_size):
            block = prepared_text[i:i+self.block_size]
            result += ''.join(block[self.key[j]] for j in range(self.block_size))
        return result

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            result = bytearray()
            for i in range(0, len(ciphertext), self.block_size):
                block = list(ciphertext[i:i+self.block_size])
                unpermuted_block = [block[self.inv_key[j]] for j in range(self.block_size)]
                result.extend(unpermuted_block)
            return bytes(result)
        
        prepared_text = CipherUtils.prepare_text(ciphertext)
        result = ""
        for i in range(0, len(prepared_text), self.block_size):
            block = prepared_text[i:i+self.block_size]
            unpermuted = [block[self.inv_key[j]] for j in range(self.block_size)]
            result += ''.join(unpermuted)
        return result.rstrip('X')

class PlayfairCipher:
    def __init__(self, key):
        key = CipherUtils.prepare_text(key) + string.ascii_uppercase
        matrix = []
        seen = set()
        for c in key:
            if c == 'J': c = 'I'
            if c not in seen and c.isalpha():
                seen.add(c)
                matrix.append(c)
        self.matrix = [matrix[i:i+5] for i in range(0, 25, 5)]
        self.pos = {}
        for r in range(5):
            for c in range(5):
                self.pos[self.matrix[r][c]] = (r, c)

    def encrypt(self, plaintext):
        if isinstance(plaintext, bytes):
            return bytes((b + 1) % 256 for b in plaintext)
        
        text = CipherUtils.prepare_text(plaintext).replace('J', 'I')
        i = 0
        while i < len(text) - 1:
            if text[i] == text[i+1]:
                text = text[:i+1] + 'X' + text[i+1:]
            i += 2
        if len(text) % 2 == 1:
            text += 'X'
        
        result = ""
        for i in range(0, len(text), 2):
            a, b = text[i], text[i+1]
            ra, ca = self.pos[a]
            rb, cb = self.pos[b]
            if ra == rb:
                result += self.matrix[ra][(ca + 1) % 5] + self.matrix[rb][(cb + 1) % 5]
            elif ca == cb:
                result += self.matrix[(ra + 1) % 5][ca] + self.matrix[(rb + 1) % 5][cb]
            else:
                result += self.matrix[ra][cb] + self.matrix[rb][ca]
        return result

    def decrypt(self, ciphertext):
        if isinstance(ciphertext, bytes):
            return bytes((b - 1) % 256 for b in ciphertext)
        
        text = CipherUtils.prepare_text(ciphertext).replace('J', 'I')
        result = ""
        for i in range(0, len(text), 2):
            a, b = text[i], text[i+1]
            ra, ca = self.pos[a]
            rb, cb = self.pos[b]
            if ra == rb:
                result += self.matrix[ra][(ca - 1) % 5] + self.matrix[rb][(cb - 1) % 5]
            elif ca == cb:
                result += self.matrix[(ra - 1) % 5][ca] + self.matrix[(rb - 1) % 5][cb]
            else:
                result += self.matrix[ra][cb] + self.matrix[rb][ca]
        return result.rstrip('X')

class OneTimePad(VigenereCipher):
    def encrypt(self, plaintext):
        prepared = CipherUtils.prepare_text(plaintext) if not isinstance(plaintext, bytes) else plaintext
        if len(self.key) < len(prepared):
            raise ValueError("One-time pad key must be at least as long as the message")
        return super().encrypt(plaintext)

    def decrypt(self, ciphertext):
        prepared = CipherUtils.prepare_text(ciphertext) if not isinstance(ciphertext, bytes) else ciphertext
        if len(self.key) < len(prepared):
            raise ValueError("One-time pad key must be at least as long as the message")
        return super().decrypt(ciphertext)

def format_output(text, group_size=5):
    if isinstance(text, bytes):
        return base64.b64encode(text).decode('utf-8')
    
    clean_text = ''.join(c for c in text if c.isalnum())
    if group_size:
        return ' '.join(clean_text[i:i+group_size] for i in range(0, len(clean_text), group_size))
    return clean_text

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/process', methods=['POST'])
def process_cipher():
    try:
        data = request.get_json()
        cipher_type = data['cipher_type']
        operation = data['operation']
        key = data['key']
        text_input = data.get('text_input', '')
        file_data = data.get('file_data', '')
        filename = data.get('filename', '')
        format_type = data.get('format_type', 'no_space')

        is_file = bool(file_data)

        if is_file:
            raw_bytes = base64.b64decode(file_data)
        else:
            raw_bytes = text_input.encode() if isinstance(text_input, str) else text_input

        if cipher_type == 'shift':
            cipher = ShiftCipher(int(key))
        elif cipher_type == 'substitution':
            if len(key) != 26:
                return jsonify({'error': 'Substitution key must be exactly 26 characters'})
            cipher = SubstitutionCipher(key)
        elif cipher_type == 'affine':
            try:
                a, b = map(int, key.split(','))
                cipher = AffineCipher(a, b)
            except:
                return jsonify({'error': 'Affine key must be two integers separated by comma (a,b)'})
        elif cipher_type == 'vigenere':
            cipher = VigenereCipher(key)
        elif cipher_type == 'hill':
            try:
                rows = key.split(';')
                matrix = [[int(x) for x in row.split(',')] for row in rows]
                cipher = HillCipher(matrix)
            except:
                return jsonify({'error': 'Hill cipher key must be a square matrix and invertible mod 26'})
        elif cipher_type == 'permutation':
            try:
                cipher = PermutationCipher(key)
            except:
                return jsonify({'error': 'Permutation key must be space-separated numbers'})
        elif cipher_type == 'playfair':
            cipher = PlayfairCipher(key)
        elif cipher_type == 'onetimepad':
            cipher = OneTimePad(key)
        else:
            return jsonify({'error': 'Invalid cipher type'})

        if is_file:
            if operation == 'encrypt':
                payload = filename.encode() + b'|||' + raw_bytes
                result = cipher.encrypt(payload)
                out_filename = f"{os.path.splitext(filename)[0]}.dat"
            else:
                decrypted = cipher.decrypt(raw_bytes)
                if not isinstance(decrypted, bytes):
                    decrypted = decrypted.encode()

                try:
                    fname, file_content = decrypted.split(b'|||', 1)
                    out_filename = fname.decode(errors="ignore")
                    result = file_content
                except Exception:
                    out_filename = f"decrypted{os.path.splitext(filename)[1]}"
                    result = decrypted

            result_data = base64.b64encode(result).decode()
            return jsonify({
                'result': result_data,
                'is_file': True,
                'filename': out_filename
            })
        else:
            if operation == 'encrypt':
                result = cipher.encrypt(text_input)
            else:
                result = cipher.decrypt(text_input)

            formatted_result = format_output(result, 5 if format_type == 'group' else None)
            return jsonify({
                'result': formatted_result,
                'is_file': False
            })

    except Exception as e:
        return jsonify({'error': str(e)})


if __name__ == '__main__':
    app.run(debug=True, port=5001)