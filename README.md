# KALAN Backend

سرویسی که سرورهای رایگان را جمع می‌کند، **واقعاً از داخل پروکسی تست می‌کند**، امتیاز می‌دهد، امضا می‌کند و به اپ می‌دهد.

## چطور کار می‌کند
1. `collector`: ۱۳ مخزن (با آینه jsDelivr و کش دیسک) → لینک‌های vless/vmess/trojan/ss/hysteria2
2. `links`: اعتبارسنجی هر لینک (UUID، کلید Reality، متد SS ...) تا یک لینک خراب کل کانفیگ را خراب نکند
3. `checker`: برای هر دسته ۴۰تایی یک پردازش sing-box با یک ورودی محلی برای هر سرور بالا می‌آید؛ `curl` از داخل هر پروکسی:
   پینگ واقعی (۵ نمونه) ← نوسان ← از دست رفتن بسته ← دسترسی به چند مقصد واقعی ← سرعت دانلود و آپلود
4. `scoring`: امتیاز ۰ تا ۱۰۰ (دسترسی ۳۵، تأخیر ۲۵، نوسان ۱۰، دانلود ۲۵، آپلود ۵ + امتیاز نوع ترافیک)
5. `db`: SQLite؛ سرورهای خراب (۶ شکست پشت‌سرهم) یا ناپدیدشده (۳ روز) حذف می‌شوند
6. `publish`: `pool.json` + `pool.sig` (ECDSA P-256) با شماره ترتیب و تاریخ انقضا؛ استخر خالی هرگز جایگزین استخر سالم نمی‌شود
7. `server`: `GET /v1/pool` (کلید API + محدودیت نرخ + ETag)، `/v1/health`، `/admin` (توکن)

## راه‌اندازی (Ubuntu/Debian)
```
sudo apt install python3-venv curl
python3 -m venv venv && . venv/bin/activate && pip install -r requirements.txt
# باینری رسمی sing-box (نسخه 1.13.x، هم‌نسخه با اپ) را از https://github.com/SagerNet/sing-box/releases بگیرید
cp config.example.json config.json      # توکن و کلید API را عوض کنید، مسیر singbox را بدهید
python -m kalan keys                    # کلید خصوصی در data/keys/private.pem (محرمانه!)، کلید عمومی چاپ می‌شود
python -m kalan once                    # یک دور کامل برای تست
python -m kalan run                     # سرویس دائمی
```
پشت Caddy/nginx با TLS بگذارید (`deploy/Caddyfile`). برای تحمل خرابی چند بک‌اند مستقل و یک آینه ثابت از پوشه `public/` (pool.json و pool.sig) بالا بیاورید.

## اتصال اپ
در `app/src/main/assets/backend.json`:
```
{"backends": ["https://api.example.com", "https://static.example.com"], "publicKey": "<خروجی keys>", "apiKey": "<یکی از api_keys>"}
```
اپ فقط استخری را می‌پذیرد که امضایش با publicKey درست باشد؛ استخر قدیمی‌تر (seq کمتر) یا منقضی را رد می‌کند و آخرین نسخه تأییدشده را کش می‌کند.

## تست
`python -m unittest tests.test_all -v`  (۱۱ تست: لینک‌ها، امتیازدهی، امضا، دیتابیس، هرس سرور خراب، API امضاشده و محافظت‌شده)
بخش sing-box/curl واقعی در محیط توسعه من اجرا نشده؛ فقط منطق اطراف آن با نسخه جعلی تست شده.
