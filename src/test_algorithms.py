import os
import sys
import numpy as np
import json
import time
import matplotlib.pyplot as plt

# Добавляем путь к src для импортов
current_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.join(current_dir, 'src')
sys.path.append(src_dir)

from utils import load_image, save_image, save_metadata, load_metadata
from metrics import calculate_entropy, calculate_correlation, calculate_npcr_uaci
from src.crypto import StreamCipher, AESCipher


def get_image_path(filename):
    # Получение абсолютного пути к изображению
    possible_paths = [
        os.path.join(current_dir, 'imgs', filename),
        os.path.join(current_dir, filename),
        os.path.join(os.path.dirname(current_dir), 'imgs', filename)
    ]

    for path in possible_paths:
        if os.path.exists(path):
            print(f"Найдено изображение: {path}")
            return path

    return os.path.join(current_dir, 'imgs', filename)


def plot_histograms(original, encrypted, algorithm, image_name, output_dir):
    # Визуализация гистограмм до и после шифрования
    try:
        fig, axes = plt.subplots(2, 3, figsize=(15, 8))
        colors = ['red', 'green', 'blue']
        channel_names = ['Red', 'Green', 'Blue']

        for i in range(3):
            # Гистограмма оригинального изображения
            axes[0, i].hist(original[:, :, i].flatten(), bins=256, color=colors[i], alpha=0.7, density=True)
            axes[0, i].set_title(f'{channel_names[i]} канал (оригинал)')
            axes[0, i].set_xlim(0, 255)
            axes[0, i].grid(True, alpha=0.3)

            # Гистограмма зашифрованного изображения
            axes[1, i].hist(encrypted[:, :, i].flatten(), bins=256, color=colors[i], alpha=0.7, density=True)
            axes[1, i].set_title(f'{channel_names[i]} канал ({algorithm})')
            axes[1, i].set_xlim(0, 255)
            axes[1, i].grid(True, alpha=0.3)

        plt.suptitle(f'Гистограммы: {image_name} - {algorithm}', fontsize=14)
        plt.tight_layout()

        hist_path = os.path.join(output_dir, f"{image_name}_{algorithm}_histograms.png")
        plt.savefig(hist_path, dpi=150, bbox_inches='tight')
        plt.close()

        print(f"    Гистограммы сохранены: {hist_path}")
        return hist_path
    except Exception as e:
        print(f"    Ошибка создания гистограмм: {e}")
        return None


def plot_comparison(original, encrypted, decrypted, algorithm, image_name, output_dir):
    # Визуальное сравнение изображений
    try:
        fig, axes = plt.subplots(2, 3, figsize=(15, 10))

        # Первая строка: оригинал, зашифрованное, разница
        images_row1 = [original, encrypted, np.abs(original.astype(int) - encrypted.astype(int))]
        titles_row1 = ['Оригинал', f'Зашифровано ({algorithm})', 'Разница (ориг-зашифр)']

        for i, (img, title) in enumerate(zip(images_row1, titles_row1)):
            axes[0, i].imshow(img)
            axes[0, i].set_title(title, fontweight='bold')
            axes[0, i].axis('off')

        # Вторая строка: оригинал, дешифрованное, разница
        images_row2 = [original, decrypted, np.abs(original.astype(int) - decrypted.astype(int))]
        titles_row2 = ['Оригинал', 'Дешифровано', 'Разница (ориг-дешифр)']

        for i, (img, title) in enumerate(zip(images_row2, titles_row2)):
            axes[1, i].imshow(img)
            axes[1, i].set_title(title, fontweight='bold')
            axes[1, i].axis('off')

        plt.suptitle(f'Визуальное сравнение: {image_name} - {algorithm}', fontsize=16)
        plt.tight_layout()

        comp_path = os.path.join(output_dir, f"{image_name}_{algorithm}_comparison.png")
        plt.savefig(comp_path, dpi=150, bbox_inches='tight')
        plt.close()

        print(f"    Сравнение сохранено: {comp_path}")
        return comp_path
    except Exception as e:
        print(f"    Ошибка создания сравнения: {e}")
        return None


def create_visualization(data, original_shape, output_path):
    # Создание визуализации для зашифрованных данных
    try:
        # Если данные уже являются изображением (numpy array)
        if hasattr(data, 'shape'):
            save_image(data, output_path)
            return output_path

        # Если данные - байты (AES), создаем визуализацию
        if isinstance(data, bytes):
            total_pixels = original_shape[0] * original_shape[1] * original_shape[2]
            bytes_needed = total_pixels

            if len(data) < bytes_needed:
                padded_data = data + b'\x00' * (bytes_needed - len(data))
                vis_data = np.frombuffer(padded_data[:bytes_needed], dtype=np.uint8)
            else:
                vis_data = np.frombuffer(data[:bytes_needed], dtype=np.uint8)

            encrypted_vis = vis_data.reshape(original_shape)
            save_image(encrypted_vis, output_path)
            return output_path

    except Exception as e:
        print(f"    Предупреждение: не удалось создать визуализацию: {e}")
        return None


def run_encryption_decryption_direct(algo, input_file, output_dir, key):
    # Прямое шифрование и дешифрование
    base_name = os.path.splitext(os.path.basename(input_file))[0]

    # Создаем папку для результатов если её нет
    os.makedirs(output_dir, exist_ok=True)

    # Файлы для результатов
    encrypted_bin_file = os.path.join(output_dir, f"{base_name}_{algo}_encrypted.bin")
    encrypted_vis_file = os.path.join(output_dir, f"{base_name}_{algo}_encrypted_vis.png")
    decrypted_file = os.path.join(output_dir, f"{base_name}_{algo}_decrypted.png")
    meta_file = os.path.join(output_dir, f"{base_name}_{algo}_encrypted.meta.json")

    print(f"  Обработка {base_name} алгоритмом {algo}")

    try:
        # Получаем абсолютный путь к изображению
        abs_input_file = get_image_path(input_file)
        if not os.path.exists(abs_input_file):
            print(f"  Ошибка: файл {abs_input_file} не найден")
            return None, None, None

        # Загрузка исходного изображения
        original = load_image(abs_input_file)
        original_shape = original.shape

        # Шифрование
        start_time = time.time()

        if algo == 'stream':
            cipher = StreamCipher(key)
            encrypted_data, iv = cipher.encrypt(original)
            encryption_time = time.time() - start_time

            # Сохраняем зашифрованные данные
            if hasattr(encrypted_data, 'tobytes'):
                with open(encrypted_bin_file, 'wb') as f:
                    f.write(encrypted_data.tobytes())
            else:
                with open(encrypted_bin_file, 'wb') as f:
                    f.write(encrypted_data)

            # Создаем визуализацию
            create_visualization(encrypted_data, original_shape, encrypted_vis_file)
            encrypted_vis = encrypted_data

            decrypted_data = cipher.decrypt(encrypted_data, iv)
            save_image(decrypted_data, decrypted_file)

        elif algo.startswith('aes-'):
            mode = algo.split('-')[1]
            cipher = AESCipher(key, mode)

            # Шифрование
            encrypted_data = cipher.encrypt(original)
            encryption_time = time.time() - start_time

            # Сохраняем зашифрованные данные как бинарный файл
            with open(encrypted_bin_file, 'wb') as f:
                f.write(encrypted_data)

            # Создаем визуализацию
            vis_path = create_visualization(encrypted_data, original_shape, encrypted_vis_file)
            encrypted_vis = load_image(vis_path) if vis_path else None

            # Метаданные
            metadata = {
                'algo': algo,
                'key_hash': hash(key) % 1000000,
                'original_shape': original_shape,
                'encryption_time': encryption_time,
                'date': time.strftime('%Y-%m-%d %H:%M:%S')
            }
            save_metadata(metadata, meta_file)

            # Дешифрование
            with open(encrypted_bin_file, 'rb') as f:
                encrypted_bin_data = f.read()

            decrypted_img = cipher.decrypt(encrypted_bin_data, original_shape)
            save_image(decrypted_img, decrypted_file)

        print(f"  Успешно за {encryption_time:.2f} сек")
        return encrypted_vis_file, decrypted_file, original, encrypted_vis

    except Exception as e:
        print(f"  Ошибка: {e}")
        import traceback
        traceback.print_exc()
        return None, None, None, None


def calculate_metrics_for_image(original, encrypted_vis_file, decrypted_file, algo):
    # Вычисление метрик для изображения
    try:
        metrics = {}

        # Загрузка изображений
        decrypted = load_image(decrypted_file)

        # Для зашифрованного изображения
        if encrypted_vis_file and os.path.exists(encrypted_vis_file):
            encrypted_vis = load_image(encrypted_vis_file)
            metrics['entropy_encrypted'] = calculate_entropy(encrypted_vis)
            metrics['correlation_encrypted'] = calculate_correlation(encrypted_vis, 'horizontal')
            metrics['npcr_original_encrypted'], metrics['uaci_original_encrypted'] = calculate_npcr_uaci(original,
                                                                                                         encrypted_vis)
        else:
            metrics['entropy_encrypted'] = ['N/A']
            metrics['correlation_encrypted'] = ['N/A']
            metrics['npcr_original_encrypted'], metrics['uaci_original_encrypted'] = ['N/A'], ['N/A']

        # Энтропия оригинального
        metrics['entropy_original'] = calculate_entropy(original)

        # Корреляция оригинального
        metrics['correlation_original'] = calculate_correlation(original, 'horizontal')

        # Проверка обратимости (NPCR/UACI между оригиналом и дешифрованным)
        metrics['npcr_original_decrypted'], metrics['uaci_original_decrypted'] = calculate_npcr_uaci(original,
                                                                                                     decrypted)

        return metrics

    except Exception as e:
        print(f"    Ошибка вычисления метрик: {e}")
        return None


def test_key_sensitivity(algo, input_file, output_dir, key):
    # Тестирование чувствительности к ключу
    base_name = os.path.splitext(os.path.basename(input_file))[0]

    print(f"  Тестирование чувствительности ключа для {algo}")

    try:
        # Получаем абсолютный путь к изображению
        abs_input_file = get_image_path(input_file)
        if not os.path.exists(abs_input_file):
            print(f"  Ошибка: файл {abs_input_file} не найден")
            return {'npcr_key_sensitivity': ['Error'], 'uaci_key_sensitivity': ['Error']}

        # Загрузка исходного изображения
        original = load_image(abs_input_file)

        # Шифрование с оригинальным ключом
        if algo == 'stream':
            cipher1 = StreamCipher(key)
            encrypted1, iv1 = cipher1.encrypt(original)
            enc1_vis = encrypted1
        elif algo.startswith('aes-'):
            mode = algo.split('-')[1]
            cipher1 = AESCipher(key, mode)
            encrypted1 = cipher1.encrypt(original)
            enc1_vis = create_comparison_visualization(encrypted1, original.shape)

        # Шифрование с измененным ключом (меняем последний символ)
        key2 = key[:-1] + chr(ord(key[-1]) ^ 1) if len(key) > 0 else 'different_key123'

        if algo == 'stream':
            cipher2 = StreamCipher(key2)
            encrypted2, iv2 = cipher2.encrypt(original)
            enc2_vis = encrypted2
        elif algo.startswith('aes-'):
            mode = algo.split('-')[1]
            cipher2 = AESCipher(key2, mode)
            encrypted2 = cipher2.encrypt(original)
            enc2_vis = create_comparison_visualization(encrypted2, original.shape)

        # Вычисление NPCR/UACI между двумя шифрами
        npcr, uaci = calculate_npcr_uaci(enc1_vis, enc2_vis)

        print(f"    NPCR: {[f'{n:.2f}' for n in npcr]}, UACI: {[f'{u:.2f}' for u in uaci]}")

        return {
            'npcr_key_sensitivity': npcr,
            'uaci_key_sensitivity': uaci
        }

    except Exception as e:
        print(f"    Ошибка тестирования чувствительности: {e}")
        return {'npcr_key_sensitivity': ['Error'], 'uaci_key_sensitivity': ['Error']}


def create_comparison_visualization(data, original_shape):
    # Создание визуализации для сравнения
    try:
        # Если данные уже являются изображением
        if hasattr(data, 'shape'):
            return data

        # Если данные - байты, преобразуем в numpy array
        if isinstance(data, bytes):
            vis_size = min(len(data), original_shape[0] * original_shape[1] * original_shape[2])
            vis_data = np.frombuffer(data[:vis_size], dtype=np.uint8)

            if vis_data.size < original_shape[0] * original_shape[1] * original_shape[2]:
                vis_data = np.pad(vis_data,
                                  (0, original_shape[0] * original_shape[1] * original_shape[2] - vis_data.size),
                                  mode='constant')

            return vis_data.reshape(original_shape)

        return None
    except:
        return None


def run_comprehensive_tests():
    # Запуск комплексного тестирования
    test_images = [
        'gradient.png',
        'checkerboard.png',
        'noise_texture.png',
        'fuko.png'
    ]

    algorithms = ['stream', 'aes-ecb', 'aes-cbc', 'aes-ctr']
    key = "my_secret_key_12"  # 16 байт

    results_dir = os.path.join(current_dir, 'results')
    visualizations_dir = os.path.join(results_dir, 'visualizations')
    os.makedirs(visualizations_dir, exist_ok=True)

    all_results = {}

    # Проверяем существование тестовых изображений
    print("\nПроверка тестовых изображений:")
    for img in test_images:
        img_path = get_image_path(img)
        if os.path.exists(img_path):
            print(f"  {img} - найден")
        else:
            print(f"  {img} - не найден")
            return {}

    for algo in algorithms:
        print(f"\n    Тестирование алгоритма: {algo}    ")
        algo_results = {}

        for image_file in test_images:
            image_name = os.path.splitext(image_file)[0]

            # Шифрование и дешифрование
            encrypted_vis_file, decrypted_file, original, encrypted_vis = run_encryption_decryption_direct(
                algo, image_file, results_dir, key
            )

            if original is None:
                continue

            # Создание визуализаций
            if encrypted_vis is not None:
                decrypted_img = load_image(decrypted_file)

                # Гистограммы
                hist_path = plot_histograms(original, encrypted_vis, algo, image_name, visualizations_dir)

                # Сравнение изображений
                comp_path = plot_comparison(original, encrypted_vis, decrypted_img, algo, image_name,
                                            visualizations_dir)

            # Вычисление метрик
            metrics = calculate_metrics_for_image(original, encrypted_vis_file, decrypted_file, algo)

            if metrics is None:
                continue

            # Тестирование чувствительности к ключу
            sensitivity_metrics = test_key_sensitivity(algo, image_file, results_dir, key)
            metrics.update(sensitivity_metrics)

            algo_results[image_name] = metrics

            # Вывод промежуточных результатов
            print(f"    Метрики для {image_name}:")
            print(f"      Корреляция оригинала: {[f'{e:.4f}' for e in metrics['correlation_original']]}")
            print(f"      Корреляция зашифр: {[f'{e:.4f}' for e in metrics['correlation_encrypted']]}")
            print(f"      Энтропия оригинала: {[f'{e:.4f}' for e in metrics['entropy_original']]}")
            print(f"      Энтропия зашифр: {[f'{e:.4f}' for e in metrics['entropy_encrypted']]}")
            print(f"      NPCR оригинал-дешифр: {[f'{n:.4f}' for n in metrics['npcr_original_decrypted']]}")
            if 'npcr_key_sensitivity' in metrics:
                print(f"      NPCR чувств. ключа: {[f'{n:.4f}' for n in metrics['npcr_key_sensitivity']]}")

        all_results[algo] = algo_results

    # Сохранение результатов
    results_file = os.path.join(results_dir, 'test_results.json')
    with open(results_file, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)

    print(f"\n  Результаты тестирования сохранены в {results_file}")

    return all_results

if __name__ == '__main__':
    results = run_comprehensive_tests()