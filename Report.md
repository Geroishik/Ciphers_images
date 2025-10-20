# Потоковый (xor c потоковым ключом)
**Код шифра:**
``` python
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
```
Разберём подробнее сам код

1)  `_init_rc4` 
Генерирует непосредственно ключ длины 256 для алгоритмом KSA, используя ключ перестановки элементов массива S. 
2) `_generate_keystream_rc4`
Здесь создается потоковый ключ, которое потом уже будет использоваться для шифрования/дешифрования. Здесь используется алгоритм PGRA, который на основе ключа и iv создает ключевую последовательность длинной с весь текст. Iv необходим тут для того, чтобы одинаковые тексты зашифровывались по разному. Если iv не указан, он просто создается рандомно из 16 бит. 
3) `encrypt` 
Функция зашифровки, где итоговый текст xor-ится с ключевым потоком, из-за чего получается зашифрованное изображение. 
4) `decrypt`
Шифр обратим, так что для расшифровки достаточно снова xor-ить текст и ключевой поток дешифровки. 

Для проверки метрик и прочих критериев для шифров есть файл test-algorithms.
## Метрики
### checkerboard.png
**Гистограммы**

![[checkerboard_stream_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

 ![[Pasted image 20251020150157.png]]
### gradient.png
**Гистограммы**

![[gradient_stream_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020150519.png]]
### noise.png
**Гистограммы**

![[noise_texture_stream_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020150637.png]]
### fuko.png
**Гистограммы**

![[fuko_stream_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020150727.png]]

# Блочный (AES-ECB, СВС, CTR)
**Код шифра**
``` python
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
```
Разберём подробнее сам код.
1) `__init__` 
Главное что там происходит, это дополняется ключ до 16, 24 или 32, что важно для работы алгоритма. 
2) `encrypt` 
Там можно выбрать режим AES, которые берутся из готовой библиотеки, но из важного в режиме CBC и CTR происходит также добавление iv и nonce соответственно.
3) `decrypt`
Все режимы AES обратимы с помощью ключа и iv/nonce.
## Принцип работы AES
Прежде всего отметим, что алгоритм AES оперирует байтами, которые интерпретируются как элементы конечного поля F($2^8$). В этом поле определены операции сложения и умножения двух элементов, результатом которых, в свою очередь, также является элемент этого поля. Рассмотрим каждую из операций:

- Сложение выполняется с помощью операции xor. Операция выполняется над двоичными числами поразрядно, то есть для двух байт $P = \{p^7, p^6, p^5, p^4, p^3, p^2, p^1, p^0\}$ и $Q = \{q^7, q^6, q^5, q^4, q^3, q^2, q^1, q^0\}$ результатом будет $R = \{r^7, r^6, r^5, r^4, r^3, r^2, r^1, r^0\}$, где $r^i=p^i\,XOR\,r^i$ .
- Умножение. Для этой операции используется представление байта в виде полинома: $p(x) = p^7x^7+p^6x^6+p^5x^5+p^4x^4+p^3x^3+p^2x^2+p^1x+p^0$ , умножение в поле F(28) в таком представлении производится по модулю неприводимого в этом поле многочлена $m(x)=x^8+x^4+x^3+x+1$. Таким образом, для того, чтобы получить результат умножения двух чисел в поле F(28), мы должны представить их в виде полиномов p(x) и q(x), затем взять остаток от деления на многочлен m(x) произведения p(x) и q(x), то есть $r(x) = p(x)q(x)mod (m(x))$, и получить коэффициенты полинома r(x), которые являются 8-битовым числом числом в поле F(28).

Предварительно данные разбиваются на блоки по 16 байт, 4x4. 
Далее ключ расширяется. 
После идет шифрование в несколько повторяющихся этапов.
1) В каждом блоке суммируются данные и ключ.
2) Потом, несколько раз (в зависимости от размера ключа) идет шифрование.
* SubBytes
Каждый байт представляется в виде двух шестнадцатеричных чисел b = (x, y), где x - 4 старших разряда b, а y - 4 младших. После чего по таблице S-box происходит замена каждого исходного байта на значение на пересечении столба и строки, которые b представляет. Сама таблица S-box обеспечивает нелинейность данных и определена заранее как константа. 
* ShiftRows
Сдвигает каждую строку блока 4x4, первую строку не сдвигает, вторая сдвигается влево на 1 байт, третья на 2 байта влево и четвертая на 3 байта влево. 
* MixColumns
Каждый столбец блока 4x4 умножается на фиксированную матрицу по правилам умножения и сложения выше.
* AddRoundKey
Ключ просто добавляется к блоку через XOR. 
3) В конце идут финальные преобразования.
* SubBytes
* ShiftRows
* AddRoundKey

Так как все преобразования выполняются однозначно, то дешифровка просто происходит в обратном порядке. 

## Отличия различных режимов
### ECB
В ECB режиме каждый блок шифруется отдельно, из-за чего возникает главная проблема такого подхода в виде возможных повторяющихся блоков. 
## CBC 
В CBC напротив, блоки шифруется последовательно и шифровка следующего блока зависит от предыдущего, отчего шифрование получается более непредсказуемым.
## CTR 
Похож на CBC, но для каждого блока вводится счетчик, который используется также в зашифровки блоков и придании им уникальность. По сути, это также превращает AES в потоковый шифр. 
## Метрики
## AES-ECB
### checkerboard.png
**Гистограммы**

![[checkerboard_aes-ecb_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154111.png]]
### gradient.png
**Гистограммы**

![[gradient_aes-ecb_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154039.png]]
### noise.png
**Гистограммы**

![[noise_texture_aes-ecb_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154129.png]]
### fuko.png
**Гистограммы**

![[fuko_aes-ecb_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154146.png]]
## AES-CBC
### checkerboard.png
**Гистограммы**

![[checkerboard_aes-cbc_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154159.png]]
### gradient.png
**Гистограммы**

![[gradient_aes-cbc_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154212.png]]
### noise.png
**Гистограммы**

![[noise_texture_aes-cbc_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154227.png]]
### fuko.png
**Гистограммы**

![[fuko_aes-cbc_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154241.png]]
## AES-CTR
### checkerboard.png
**Гистограммы**

![[checkerboard_aes-ctr_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154311.png]]
### gradient.png
**Гистограммы**

![[gradient_aes-ctr_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154258.png]]
### noise.png
**Гистограммы**

![[noise_texture_aes-ctr_histograms.png]]


**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154325.png]]
### fuko.png
**Гистограммы**

![[fuko_aes-ctr_histograms.png]]

**Корреляция, энтропия, NPCR, UACI, чувствительность к ключу**

![[Pasted image 20251020154336.png]]
