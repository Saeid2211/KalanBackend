# KALAN Backend

سرویسی که سرورهای رایگان را جمع می‌کند، **واقعاً از داخل پروکسی تست می‌کند**، امتیاز می‌دهد، امضا می‌کند و به اپ می‌دهد.

## چطور کار می‌کند
1. `collector`: فقط سه ورودی فعال و مستقل، همراه با کش و آینهٔ GitHub در جایی که پشتیبانی شود:
   - NodeRadar: `https://radarhub.top/v2ray.txt`
   - morpheusadam (بستهٔ best): `https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/best.txt`
   - 0xRadikal (فهرست verified): `https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt`
2. `links`: استخراج لینک خام یا base64، اعتبارسنجی ساختاری و حذف موارد تکراری؛ فهرست منابع قدیمی از configهای قبلی نیز غیرفعال می‌شود.
3. `checker`: برای هر دستهٔ ۲۰تایی یک پردازش sing-box و ورودی محلی جداگانه برای هر سرور؛ درخواست‌های HTTP، IP خروجی، پایداری ۳۰ثانیه‌ای، دانلود واقعی ۵MB و آپلود از همان outbound.
4. `scoring`: فقط عبور از تمام دروازه‌ها اجازهٔ امتیاز و انتشار می‌دهد.
5. `db`: SQLite؛ با تغییر سه منبع، رکوردها و تاریخچهٔ منابع قدیمی پاک می‌شوند و اسکن کامل جدید اجباری است.
6. `publish`: فقط استخر امضاشدهٔ معتبر منتشر می‌شود؛ استخر خالی جایگزین آخرین snapshot امضاشده نمی‌شود.
7. `server`: `GET /v1/pool`، `GET /v1/health` و پنل مدیریتی محافظت‌شده.

### ظرفیت بررسی
- ۷ مسیر مستقل sing-box؛ هر مسیر حداکثر ۵ سرور را هم‌زمان می‌سنجد: حداکثر ۳۵ آزمون واقعی موازی.
- اسکن کامل حداکثر ۱٬۰۰۰ کاندید هر ۶ ساعت؛ اسکن افزایشی حداکثر ۱۰۵ کاندید در هر چرخه.
- استخر منتشرشده حداکثر ۲۴ سرور برتر را نگه می‌دارد؛ حداقل سرعت دانلود و آپلود همچنان اعمال می‌شود.
- Workerها در بک‌اند اجرا می‌شوند و رابط اپ فقط استخر امضاشده را دریافت می‌کند.

**اجرای دائمی:** `python -m kalan run` روی میزبان همیشه‌روشن، چرخهٔ Worker را در همان سرویس اجرا می‌کند؛ فایل `deploy/kalan.service` برای اجرای خودکار با systemd است. GitHub Actions فقط اجرای زمان‌بندی‌شدهٔ دوره‌ای (حداقل هر ۵ دقیقه) انجام می‌دهد و به‌تنهایی پردازش دائمی ۲۴/۷ نیست.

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
