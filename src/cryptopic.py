import argparse
import sys
import os
import numpy as np
from .crypto import StreamCipher, AESCipher
from .utils import load_image, save_image, save_metadata, load_metadata


def main():
    parser = argparse.ArgumentParser(description='CryptoPic - Image Encryption Tool')
    parser.add_argument('--mode', choices=['encrypt', 'decrypt'], required=True)
    parser.add_argument('--in', dest='input_file', required=True)
    parser.add_argument('--out', dest='output_file', required=True)
    parser.add_argument('--algo', choices=['stream', 'aes-ecb', 'aes-cbc', 'aes-ctr'], required=True)
    parser.add_argument('--key', required=True)
    parser.add_argument('--iv', help='IV in hex format')
    parser.add_argument('--nonce', help='Nonce in hex format')
    parser.add_argument('--meta', help='Metadata file')

    args = parser.parse_args()

    try:
        if args.mode == 'encrypt':
            encrypt_image(args)
        else:
            decrypt_image(args)

    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


def encrypt_image(args):
    # Загрузка изображения
    img = load_image(args.input_file)
    original_shape = img.shape

    # Определяем файл метаданных
    meta_file = args.meta or f"{os.path.splitext(args.output_file)[0]}.meta.json"

    # Генерация IV/nonce если не предоставлен
    iv = None
    if args.algo in ['aes-cbc', 'aes-ctr', 'stream']:
        if args.iv:
            iv = bytes.fromhex(args.iv)
        elif args.nonce:
            iv = bytes.fromhex(args.nonce)
        else:
            # Генерируем соответствующий IV/nonce для каждого алгоритма
            if args.algo == 'stream':
                iv = os.urandom(16)
            elif args.algo == 'aes-cbc':
                iv = os.urandom(16)
            elif args.algo == 'aes-ctr':
                iv = os.urandom(8)

    # Выбор алгоритма шифрования
    if args.algo.startswith('aes-'):
        mode = args.algo.split('-')[1]
        cipher = AESCipher(args.key, mode)
        encrypted_data = cipher.encrypt(img, iv)

        # Сохраняем зашифрованные данные как бинарный файл
        with open(args.output_file, 'wb') as f:
            f.write(encrypted_data)

    elif args.algo == 'stream':
        cipher = StreamCipher(args.key)
        encrypted_img, iv = cipher.encrypt(img, iv)
        # Сохраняем зашифрованное изображение
        save_image(encrypted_img, args.output_file)

    # Сохранение метаданных
    metadata = {
        'algo': args.algo,
        'original_shape': original_shape,
        'date': np.datetime64('now').astype(str)
    }

    if iv is not None:
        metadata['iv'] = iv.hex()

    save_metadata(metadata, meta_file)
    print(f"Encryption complete. Metadata saved to {meta_file}")


def decrypt_image(args):
    # Определяем файл метаданных
    meta_file = args.meta or f"{os.path.splitext(args.input_file)[0]}.meta.json"

    # Загрузка метаданных
    metadata = load_metadata(meta_file)
    original_shape = tuple(metadata['original_shape'])
    iv = bytes.fromhex(metadata.get('iv', '')) if metadata.get('iv') else None

    # Выбор алгоритма дешифрования
    if metadata['algo'].startswith('aes-'):
        mode = metadata['algo'].split('-')[1]
        cipher = AESCipher(args.key, mode)

        # Чтение бинарных данных для AES
        with open(args.input_file, 'rb') as f:
            encrypted_data = f.read()

        decrypted_img = cipher.decrypt(encrypted_data, original_shape)

    elif metadata['algo'] == 'stream':
        cipher = StreamCipher(args.key)
        encrypted_img = load_image(args.input_file)
        decrypted_img = cipher.decrypt(encrypted_img, iv)

    # Сохранение дешифрованного изображения
    save_image(decrypted_img, args.output_file)
    print("Decryption complete")


if __name__ == '__main__':
    main()