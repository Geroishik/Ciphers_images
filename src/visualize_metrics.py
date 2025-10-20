import matplotlib.pyplot as plt


def plot_histograms(original, encrypted, algorithm, output_path):
    # Визуализация гистограмм до и после шифрования
    fig, axes = plt.subplots(2, 3, figsize=(15, 10))
    colors = ['red', 'green', 'blue']
    channel_names = ['Red', 'Green', 'Blue']

    for i in range(3):
        # Гистограмма оригинального изображения
        axes[0, i].hist(original[:, :, i].flatten(), bins=256, color=colors[i], alpha=0.7)
        axes[0, i].set_title(f'{channel_names[i]} канал (оригинал)')
        axes[0, i].set_xlim(0, 255)

        # Гистограмма зашифрованного изображения
        axes[1, i].hist(encrypted[:, :, i].flatten(), bins=256, color=colors[i], alpha=0.7)
        axes[1, i].set_title(f'{channel_names[i]} канал ({algorithm})')
        axes[1, i].set_xlim(0, 255)

    plt.tight_layout()
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()


def plot_comparison(original, encrypted, decrypted, algorithm, output_path):
    # Визуальное сравнение изображений
    fig, axes = plt.subplots(1, 3, figsize=(15, 5))

    images = [original, encrypted, decrypted]
    titles = ['Оригинал', f'Зашифровано ({algorithm})', 'Дешифровано']

    for i, (img, title) in enumerate(zip(images, titles)):
        axes[i].imshow(img)
        axes[i].set_title(title)
        axes[i].axis('off')

    plt.tight_layout()
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()
