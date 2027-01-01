# OSINT Phone Kit (Android — Zero Trackers, Local AI, iPhone-Style Launcher)

Автономная open-source сборка для превращения Android-смартфона (протестировано на бюджетном 4 GB RAM устройстве, Android 11+) в чистый **OSINT + White-Hat + OPSEC** инструмент с **локальной нейросетью** и минималистичным лаунчером.

> **Дисклеймер:** Проект предназначен исключительно для законного OSINT (разведка по открытым источникам), белого хакерства (аудит собственных ресурсов с разрешения) и повышения личной приватности. Не содержит никаких закрытых/утекших баз данных, рекламы или телеметрии.

---

## Скриншоты сборки

| GlassHome (Titanium) | OSINT Hub v5.3 | Живой скан (Bento UI) | Стек приватности + Local AI | Orbot Tor + Quad9 DNS |
| :---: | :---: | :---: | :---: | :---: |
| <img src="docs/screenshots/01_glasshome_launcher.png" width="180" alt="GlassHome Launcher"> | <img src="docs/screenshots/02_osint_hub_home.png" width="180" alt="OSINT Hub Home"> | <img src="docs/screenshots/03_osint_hub_scan.png" width="180" alt="OSINT Hub Scan"> | <img src="docs/screenshots/04_privacy_ai_stack.png" width="180" alt="Privacy and Local AI Stack"> | <img src="docs/screenshots/05_orbot_tor_quad9.png" width="180" alt="Orbot Tor and Quad9 DNS"> |

---

## Что внутри репозитория

### 1. `OSINT Hub` v5.3 (`osint-hub/` • APK: `releases/OSINT-Hub-v5.3.apk`)
Лёгкое нативное Android-приложение (~65 КБ, без рекламы, без аналитики, Dark Bento Grid UI):
- **🔍 Вкладка OSINT (70+ открытых источников без KYC и ключей):**
  - Никнеймы (71+ площадка), VK / MAX, телефоны (DEF + Live MNP оператор), Email, Домены (DNS DoH, RDAP, TLS-сертификаты, crt.sh субдомены, Wayback CDX, Redirect Chain), IP (Shodan InternetDB порты/CVE, ip-api флаги VPN/Proxy/VPS, IPinfo, RIPE BGP), ASN префиксы, MAC OUI, крипто-кошельки (BTC/ETH/TRX).
  - Авто-пивот (доразведка найденных связей) и переключатель **Tor / Orbot (`127.0.0.1:9050`)**.
- **🏛️ Вкладка ФИО / Гос:**
  - Поиск по **ФИО / ИНН + Город + Дата рождения + Ключевые слова** (авто-транслит, инициалы, точные и широкие дорки по соцсетям, PDF/DOCX, госзакупкам, объявлениям).
  - 15 открытых официальных госреестров и бизнес-баз РФ в 1 тап: **ФССП**, **ФНС Прозрачный бизнес**, **ЕГРЮЛ/ЕГРИП**, **Федресурс (банкротства)**, **КАД Арбитр**, **ГАС Правосудие**, **Мосгорсуд**, **СудАкт**, **Реестр залогов**, **Наследственные дела**, **МВД Розыск**, **Самозанятые**, **Rusprofile**, **Checko**, **List-Org** (с авто-копированием ФИО в буфер обмена для форм с капчей).
- **🛡️ Вкладка Audit (White-Hat):**
  - Оценка безопасности сайта (A–F), аудит HTTP-заголовков, TLS, SPF/DMARC/CAA, `robots.txt` / `security.txt`, сканер топ-20 TCP-портов с баннерами и живые субдомены.
- **🧰 Вкладка Tools (100% офлайн):**
  - Декодер JWT, CIDR-калькулятор подсетей, Base64, URL Encode/Decode, Hex, SHA-256, Unix Timestamp.
- **🤖 Локальный AI-анализ (`127.0.0.1:8080`):**
  - Прямой разбор отчётов через локальный `llama-server` (`Qwen2.5-1.5B-Instruct`) или экспорт промпта в **PocketPal AI** + мгновенный офлайн-фоллбэк без RAM.

### 2. `GlassHome` v2.0 (`glass-home/` • APK: `releases/GlassHome-v2.0.apk`)
Кастомный минималистичный Android-лаунчер в стиле iPhone 15 Pro Titanium (~250 КБ, без телеметрии и рекламы):
- Dynamic Island, 3-страничный SpringBoard, виджеты, App Library по категориям, Spotlight-поиск, iOS Control Center с реальным управлением фонариком, яркостью и громкостью.

### 3. Скрипты (`scripts/`)
- `scripts/setup_ai_server.sh` — установка `llama-server` в **Termux** + ярлыки `ai-start` / `ai-stop` (и для **Termux:Widget**) для 1-тап запуска локальной нейросети `Qwen2.5-1.5B-Instruct Q4_K_M` на 4 GB RAM устройствах.
- `scripts/sync_from_phone.command` — офлайн-скрипт для macOS: переносит последнюю заметку из **Markor** или сохранённый отчёт из **OSINT Hub** по USB сразу в буфер обмена Mac (`Cmd+V`) без интернета и сторонних сайтов.

---

## Быстрая установка

### Установка готовых APK (через ADB или прямо на телефоне)
```bash
adb install -r releases/OSINT-Hub-v5.3.apk
adb install -r releases/GlassHome-v2.0.apk
```

### Сборка из исходников (требуется Android SDK + JDK 17)
```bash
cd osint-hub && ./build_apk.sh
cd ../glass-home && ./build_glass.sh
```

### Запуск локальной нейросети (Qwen2.5-1.5B на 4 GB RAM)
1. Поставь **Termux** и **Termux:Widget** из **F-Droid**.
2. Загрузи модель `qwen2.5-1.5b-instruct-q4_k_m.gguf` (~1.04 ГБ) с HuggingFace в `/sdcard/Download/`.
3. Запусти в Termux:
   ```bash
   termux-setup-storage
   bash setup_ai_server.sh
   ```
4. Включай сервер командой `ai-start` (или ярлыком **AI-Server-START**), сворачивай Termux и жми **«🤖 AI-анализ»** в **OSINT Hub**. Выключение: `ai-stop`.

---

## Рекомендуемый стек Open-Source приложений (F-Droid)
- **Сеть и приватность:** Fennec (Firefox), Orbot (Tor), NetGuard, PCAPdroid, URLCheck, Private DNS (`dns.quad9.net`)
- **Анализ и разведка:** NetworkMapper (Nmap), WiFiAnalyzer, AirGuard (BLE/AirTag радар), Tower Collector
- **Безопасность и заметки:** KeePassDX, Aegis (2FA), Scrambled Exif, HeliBoard (офлайн-клавиатура), Markor, Organic Maps, Shelter, PocketPal AI

## Лицензия
MIT License — см. [LICENSE](LICENSE).
