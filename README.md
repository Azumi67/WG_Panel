<h1 align="center" dir="ltr"> WG Panel — v5.0.0</h1>

<p align="center" dir="ltr"><a href="README.md">فارسی</a> · <a href="README.en.md">English</a> · <a href="https://github.com/Azumi67/WG_Panel/releases">Releases</a> · <a href="https://github.com/Azumi67/WG_Panel/issues">Issues</a> · <a href="LICENSE">License</a></p>

<p align="center"><a href="https://github.com/Azumi67/WG_Panel/releases"><img src="https://img.shields.io/badge/Version-5.0.0-blue?logo=github" alt="Version 5.0.0"></a> <img src="https://img.shields.io/badge/WireGuard-AmneziaWG-88171A?logo=wireguard" alt="WireGuard and AmneziaWG"> <img src="https://img.shields.io/badge/Database-PostgreSQL-336791?logo=postgresql&amp;logoColor=white" alt="PostgreSQL"></p>


<p dir="rtl" align="right">پنل تحت وب برای مدیریت متمرکز WireGuard و AmneziaWG، Peerها، اشتراک‌ها، نودها، نمایندگان فروش و ربات‌های تلگرام با پایگاه داده PostgreSQL.</p>

<p dir="rtl" align="right"><strong><img src="docs/readme-icons/notice.svg" width="20" height="20" align="absmiddle" alt="">&nbsp; پیش از به‌روزرسانی:</strong> از اطلاعات خود نسخه پشتیبان تهیه کنید، از سرور Snapshot بگیرید و نسخه جدید را ابتدا روی یک VPS آزمایشی بررسی کنید.</p>

<h3 dir="rtl" align="right">امکانات نسخه 5.0.0</h3>

<ul dir="rtl" align="right">
<li>رابط کاربری Nova با حالت روشن و تاریک، منوی کناری کم‌حجم، آیکون‌های اختصاصی SVG، خوانایی بهتر و پشتیبانی از موبایل و زبان‌های راست‌به‌چپ (RTL).</li>
<li>بهبود عملکرد PostgreSQL، صف پردازش عملیات، مدیریت نمایندگان فروش، QoS و پایداری هر سه ربات مستقل تلگرام.</li>
<li>بهبود AdGuard با نمایش وضعیت و گزارش عملیات، بررسی منابع سرور و امکان توقف موقت (Pause) و فعال‌سازی مجدد (Resume) هر Policy بدون حذف Targetهای آن.</li>
<li>رفع خطای ذخیره Endpoint و ساخت و ترمیم خودکار لینک عمومی Peerهای مستقل (Issues #32 و #33).</li>
<li>بهبود طراحی صفحات عمومی Peer و Subscription، نمایش بهتر در موبایل، امکان اسکرول در پیش‌نمایش، دسترسی آسان‌تر به گزینه Nova Room و اعلان‌های خواناتر در حالت تاریک.</li>
<li>بهبود اعتبارسنجی Backup، بازیابی PostgreSQL و بازگشت امن به نسخه قبلی (Rollback).</li>
<li>پشتیبانی از <bdi dir="ltr">AmneziaWG 2.0 / 3.1</bdi> و امکان نصب اختیاری AWG هنگام نصب پنل و نود.</li>
<li>بازطراحی فرم ساخت Interface با امکان انتخاب WireGuard یا AmneziaWG در هر سه Layout.</li>
<li>بهبود مدیریت نودها، Runtime و Diagnostics، همراه با بررسی اصالت فایل‌های Release هنگام نصب و به‌روزرسانی.</li>
<li>پشتیبان‌گیری رمزنگاری‌شده با <bdi dir="ltr">AES-256-GCM</bdi> و تاریخچه بازیابی.</li>
<li>طراحی فشرده‌تر بخش تنظیمات و دسترسی Subscription، نمایش QR در مرکز صفحه، ترمیم لینک عمومی و پیش‌نمایش قابل اسکرول در موبایل و دسکتاپ.</li>
<li>کنترل مستقل هر سه ربات تلگرام (Restart، Stop و Resume)، اعمال خودکار توکن جدید و امکان اتصال یا قطع اتصال ربات فروشگاه بدون بارگذاری مجدد صفحه.</li>
<li>مدیریت حساب‌های Team با تعیین دسترسی توسط مدیر، امکان استفاده از ربات ادمین با شناسه عددی تلگرام، گزارش‌های مالی Finance و امکانات امنیتی Shield.</li>
<li>یکسان‌سازی اندازه سربرگ‌ها، بهبود خوانایی اعلان‌های Nova و اصلاح اعلان‌ها و Update Center در Modern و Legacy.</li>
<li>دکمه قلب (Star project) در هر سه Layout؛ با کلیک روی آن به GitHub هدایت می‌شوید و می‌توانید با حساب خود به پروژه ستاره بدهید.</li>
</ul>

<p dir="rtl" align="right"><a href="https://github.com/Azumi67/WG_Panel/releases">مشاهده توضیحات کامل نسخه‌های منتشرشده در GitHub</a></p>

<h2 dir="rtl" align="right">راهنمای نصب و به‌روزرسانی</h2>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/install.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; نصب پنل و نود</strong></summary>

<hr>

<p dir="rtl" align="right">برای نصب جدید روی Ubuntu یا Debian نیازی به دریافت کامل مخزن پروژه (Clone) نیست. اسکریپت نصب، فایل‌های انتشار را از GitHub دریافت می‌کند، امضای دیجیتال و هش SHA-256 آن‌ها را بررسی می‌کند و پس از نصب کد برنامه، منوی راه‌اندازی را باز می‌کند. ابتدا پیش‌نیازها را نصب و کلید عمومی را از منبع معتبر پروژه دریافت کنید.</p>

<div dir="ltr" align="left">

```bash
sudo apt-get update
sudo apt-get install -y curl python3 openssl ca-certificates
```

</div>

<p dir="rtl" align="right">فایل <code dir="ltr">update-public-key.pem</code> را از <a href="https://github.com/Azumi67/WG_Panel/releases">Releases</a> دریافت کنید (در صورت انتشار توسط توسعه‌دهنده پروژه). Fingerprint کلید را با مقداری که از یک منبع معتبر و مستقل اعلام شده است مقایسه کنید:</p>

<div dir="ltr" align="left">

```bash
openssl pkey -pubin -in update-public-key.pem -outform DER | sha256sum
```

</div>

<p dir="rtl" align="right">پس از اطمینان از مطابقت Fingerprint، کلید عمومی را روی سرور نصب کنید:</p>

<div dir="ltr" align="left">

```bash
sudo install -d -o root -g root -m 0755 /etc/wgpanel
sudo install -o root -g root -m 0644 update-public-key.pem /etc/wgpanel/update-public-key.pem
```

</div>

<p dir="rtl" align="right"><b>نکته:</b> نصب آنلاین زمانی امکان‌پذیر است که تگ نسخه 5.0.0 و هر سه فایل انتشار (<code dir="ltr">wgpanel-release.zip</code>، <code dir="ltr">wgpanel-release.json</code> و <code dir="ltr">wgpanel-release.sig</code>) در GitHub منتشر شده باشند.</p>

<h4 dir="rtl" align="right">نصب پنل</h4>

<p dir="rtl" align="right">اگر برای نخستین بار پنل را نصب می‌کنید و پایگاه داده اختصاصی ندارید، ابتدا PostgreSQL را آماده کنید:</p>

<div dir="ltr" align="left">

```bash
sudo apt-get install -y postgresql postgresql-client
sudo systemctl enable --now postgresql
sudo -u postgres createuser --pwprompt wgpanel
sudo -u postgres createdb --owner=wgpanel wgpanel
```

</div>

<p dir="rtl" align="right">در منوی راه‌اندازی، مقدار <code dir="ltr">DATABASE_URL</code> را مطابق نمونه زیر وارد کنید. به‌جای <code dir="ltr">ENCODED_PASSWORD</code>، رمز عبور پایگاه داده را با قالب URL-encoded بنویسید.</p>

<div dir="ltr" align="left">

```ini
DATABASE_URL=postgresql+psycopg://wgpanel:ENCODED_PASSWORD@127.0.0.1:5432/wgpanel
```

</div>

<p dir="rtl" align="right">برای دانلود و نصب نسخه 5.0.0 نیازی به Clone کردن پروژه ندارید:</p>

<div dir="ltr" align="left">

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v5.0.0/wg.sh \
  -o wg.sh
```

</div>

<p dir="rtl" align="right">پیش از اجرای اسکریپت با دسترسی root، مطمئن شوید که محتوای آن با کد بررسی‌شده همان نسخه مطابقت دارد. سپس آن را اجرا کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./wg.sh --target v5.0.0
```

</div>

<p dir="rtl" align="right">روش جایگزین برای نصب آفلاین: فایل‌های <code dir="ltr">wgpanel-release.zip</code>، <code dir="ltr">wgpanel-release.json</code> و <code dir="ltr">wgpanel-release.sig</code> را در یک پوشه قرار دهید و دستور زیر را اجرا کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./wg.sh --archive ./wgpanel-release.zip
```

</div>

<p dir="rtl" align="right">در منوی اصلی گزینه <bdi dir="ltr">2) Install &amp; setup</bdi> و سپس <bdi dir="ltr">1) Full installation</bdi> را انتخاب کنید. مراحل نصب پیش‌نیازها، انتخاب مسیر پروژه، تنظیم متغیرهای محیطی، راه‌اندازی WireGuard، پنل، Runtime و سرویس‌ها را طی کنید. نصب ربات ادمین و AmneziaWG اختیاری است.</p>

<p dir="rtl" align="right">برای نصب AWG در پایان راه‌اندازی، به پرسش <bdi dir="ltr">Optional: Install and verify AmneziaWG runtime now?</bdi> پاسخ Yes بدهید و AWG 2.0 یا AWG 3.1 را انتخاب کنید. نتیجه Install &amp; Verify را در بخش AmneziaWG یا Diagnostics بررسی کنید.</p>

<p dir="rtl" align="right">برای ورود مجدد به منو:</p>

<div dir="ltr" align="left">

```bash
sudo wgpanel
```

</div>

<p dir="rtl" align="right">برای نصب جداگانه AWG از مسیر <bdi dir="ltr">2) Install &amp; setup → 8) AmneziaWG runtime</bdi> استفاده کنید. اگر راه‌اندازی ناتمام ماند، اسکریپت نصب اولیه (Bootstrap) را دوباره روی مسیر نصب موجود اجرا نکنید؛ مراحل را از همین منوی خط فرمان ادامه دهید.</p>

<h4 dir="rtl" align="right">نصب نود</h4>

<p dir="rtl" align="right">روی سرور نود نیز پیش‌نیازها و کلید عمومی را مطابق بخش قبل آماده کنید. برای دریافت مستقیم اسکریپت نصب نود:</p>

<div dir="ltr" align="left">

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v5.0.0/agent/node.sh \
  -o node.sh
```

</div>

<p dir="rtl" align="right">پس از بررسی اسکریپت، آن را اجرا کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./node.sh --target v5.0.0
```

</div>

<p dir="rtl" align="right">روش جایگزین، نصب با استفاده از فایل‌های انتشار است:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./node.sh --archive ./wgpanel-release.zip
```

</div>

<p dir="rtl" align="right">در منوی خط فرمان، بخش <bdi dir="ltr">2) Install &amp; setup</bdi> را باز کنید؛ ابتدا گزینه 1 برای انتخاب منبع و نصب پیش‌نیازها و سپس گزینه 2 برای تنظیم WireGuard، متغیرهای محیطی، TLS و سرویس را انتخاب کنید. در پایان می‌توانید AmneziaWG را نیز نصب کنید یا بعداً از گزینه 3 همان منو استفاده کنید.</p>

<div dir="ltr" align="left">

```bash
sudo wgnode
```

</div>

<p dir="rtl" align="right">پس از نصب، از بخش Nodes پنل، Base URL و API Key نود را وارد کنید و گزینه Test Connection را بزنید. نصب نود نیازی به ایجاد پایگاه داده PostgreSQL روی سرور آن ندارد.</p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/update.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; به‌روزرسانی و Migrate</strong></summary>

<hr>

<p dir="rtl" align="right">پیش از ارتقا، از پایگاه داده، کلیدهای بازیابی و تنظیمات VPN نسخه پشتیبان معتبر تهیه کنید و از VPS نیز یک Snapshot مستقل بگیرید. نصب فعلی را حذف نکنید.</p>

<h3 dir="rtl" align="right">ارتقا به آخرین نسخه رسمی و امضاشده</h3>

<p dir="rtl" align="right"><b>ارتقا از مرکز به‌روزرسانی (Update Center):</b> نسخه واسط امضاشده <bdi dir="ltr">v4.0.1</bdi> برای کاربران نسخه اصلی 4.0.0 به‌عنوان Latest در GitHub مشخص می‌شود. در نصب مستقیم پنل روی سرور با PostgreSQL و سرویس دارای دسترسی root، پس از تأیید نصب نسخه واسط و آزاد شدن قفل به‌روزرسانی، فرایند Migrate به نسخه امضاشده <bdi dir="ltr">v5.0.0</bdi> به‌صورت خودکار آغاز می‌شود. اگر اجرای خودکار ممکن نبود، نسخه 5 را در Update Center انتخاب کنید. تا پایان عملیات، درخواست دیگری برای ارتقا ارسال نکنید. اگر نصب شما قبلاً نسخه جدیدتری را به‌عنوان حداقل نسخه مجاز (Release Floor) ثبت کرده است، از اسکریپت ارتقای مستقیم استفاده کنید. از نسخه 5 به بعد، مرکز به‌روزرسانی و اسکریپت‌های جدید، جدیدترین نسخه پایدار را از فهرست Releases پیدا می‌کنند و امضای آن را بررسی می‌کنند؛ به همین دلیل Latest می‌تواند برای نسخه واسط باقی بماند. ارتقای نودهای قدیمی به‌صورت جداگانه با اسکریپت جدید انجام می‌شود.</p>

<p dir="rtl" align="right"><b>به‌روزرسانی از خط فرمان در Ubuntu/Debian:</b> اسکریپت ارتقای نسخه 5 را دریافت و اصالت آن و کلید عمومی موجود را بررسی کنید. سپس آخرین نسخه پایدار و امضاشده را نصب کنید. همین اسکریپت برای نسخه‌های بعدی نیز قابل استفاده است:</p>

<div dir="ltr" align="left">

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v5.0.0/upgrade.sh \
  -o upgrade.sh
# Independently verify the script against the reviewed release source.
sudo bash ./upgrade.sh
```

</div>

<p dir="rtl" align="right">برای ارتقای آفلاین، سه فایل انتشار <code dir="ltr">wgpanel-release.zip</code>، <code dir="ltr">wgpanel-release.json</code> و <code dir="ltr">wgpanel-release.sig</code> را در یک پوشه قرار دهید. فایل خودکار Source code (zip) در GitHub برای این روش مناسب نیست:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./upgrade.sh --archive ./wgpanel-release.zip
```

</div>

<p dir="rtl" align="right">اگر چند مسیر نصب وجود دارد، با گزینه <code dir="ltr">--destination</code> مسیر دقیق نصب فعلی را مشخص کنید. ابزار ارتقا، سازگاری پایگاه داده، پیش‌نیازها، وضعیت بازیابی و سرویس‌ها را بررسی می‌کند. فایل‌های جدید را به‌صورت دستی روی نصب فعال کپی نکنید و فایل VERSION را تغییر ندهید. پس از پایان عملیات، وضعیت سرویس‌ها، اطلاعات کاربران، اتصال VPN، ربات‌ها و نودها را بررسی کنید.</p>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong>نصب‌های قدیمی، SQLite و نصب‌های سفارشی</strong></summary>

<hr>

<p dir="rtl" align="right">ارتقا از نسخه‌های 3، 4 و 5 در نصب مستقیم پنل با PostgreSQL، پس از بررسی پیش‌نیازها، ساختار پایگاه داده و امکان بازیابی انجام می‌شود. نسخه‌های 1 و 2، نصب‌های بدون VERSION معتبر، SQLite، نسخه‌های قدیمی تغییریافته، سرویس‌های سفارشی و Docker نیازمند بررسی جداگانه هستند. برای رفع خطا، محدودیت Release Floor را حذف نکنید، پایگاه داده را از نو نسازید و فایل‌های برنامه را دستی جایگزین نکنید. نصب اصلی و نسخه پشتیبان را حفظ کنید و گزارش خطا را بدون اطلاعات محرمانه برای پشتیبانی بفرستید.</p>
<hr>

</details>

<hr>

</details>

<h2 dir="rtl" align="right">امکانات پنل</h2>

<p dir="rtl" align="right">برای مشاهده امکانات هر بخش، روی عنوان آن کلیک کنید.</p>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/dashboard.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; داشبورد و ظاهر پنل</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>نمایش وضعیت CPU، RAM، فضای دیسک، شبکه، Interfaceها، Peerها، نودها و میزان مصرف کاربران.</li>
<li>سه Layout مجزا (Nova، Modern و Legacy) با حالت روشن، تاریک و خودکار و طراحی سازگار با موبایل و دسکتاپ.</li>
<li>نمایش وضعیت سرویس‌ها، پیشرفت عملیات و Logها، همراه با دسترسی به Settings و Update Center.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/peers.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مدیریت Peer و Interface</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ساخت تکی و گروهی Peer، ویرایش، حذف، فعال یا غیرفعال کردن و Reset حجم مصرفی و مدت اعتبار در سرور اصلی و نودها.</li>
<li>تعیین محدودیت حجم و زمان، شروع اعتبار از اولین اتصال، امکان دسترسی نامحدود و نمایش وضعیت اتصال و میزان مصرف.</li>
<li>دریافت Config، QR Code و لینک اختصاصی؛ جست‌وجو، فیلتر، اطلاعات تماس و Profileهای قابل استفاده مجدد.</li>
<li>فرم ساده‌تر ساخت Interface با انتخاب WireGuard یا AmneziaWG (گزینه AWG پس از تأیید موفق Runtime فعال می‌شود)؛ مدیریت Interfaceهای سرور اصلی و نودهای سازگار.</li>
<li>تنظیم DNS، MTU، Keepalive، Allowed IPs، Endpoint، Fixed Client Endpoint، شبکه‌های داخلی و تنظیمات Forwarding و NAT در مواردی که پنل پشتیبانی می‌کند.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/awg.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; AmneziaWG</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>مدیریت Runtime نسخه‌های 2.0 و 3.1 AWG؛ نصب، Verify و Diagnostics از پنل و CLI.</li>
<li>ساخت Interface از بخش Peers پس از تأیید موفق Runtime؛ Interface جدید AWG ابتدا در حالت Stopped ساخته می‌شود.</li>
<li>Config و QR Code متناسب با پروتکل و لینک کلاینت سازگار در صفحه اختصاصی؛ امکان ترکیب WG و AWG در Subscriptionهای پشتیبانی‌شده.</li>
<li>مدیریت Peerهای AWG روی نودها و قابلیت Outage Guard همچنان آزمایشی هستند.</li>
</ul>

<h4 dir="rtl" align="right">نصب AmneziaWG و ساخت Interface</h4>

<p dir="rtl" align="right">برای نصب از خط فرمان: <bdi dir="ltr">sudo wgpanel → 2) Install &amp; setup → 8) AmneziaWG runtime</bdi>. این گزینه هنگام نصب کامل (Full installation) نیز در دسترس است.</p>

<ol dir="rtl" align="right">
<li>از منوی پنل وارد بخش <b>AmneziaWG</b> شوید و در قسمت انتخاب سرور، سرور اصلی (Local) یا نود موردنظر را انتخاب کنید. سرور باید از نصب استاندارد Linux با systemd پشتیبانی کند.</li>
<li>روی <b>Runtime</b> کلیک کنید، AWG 2.0 یا AWG 3.1 را انتخاب کنید، گزینه تأیید را علامت بزنید و <b>Install &amp; verify</b> را اجرا کنید. منتظر بمانید تا نصب و بررسی Runtime کامل شود. روی هر سرور فقط یک نسخه AWG قابل نصب است و Interfaceهای فعلی WireGuard بدون تغییر باقی می‌مانند.</li>
<li>از مسیر <b>Peers → New interface</b>، گزینه AmneziaWG را انتخاب کنید. یک نام منحصربه‌فرد برای Interface، یک Subnet خصوصی بدون تداخل و یک پورت آزاد UDP وارد کنید. Interface ابتدا در حالت Stopped ساخته می‌شود؛ پس از بررسی آن را با Start فعال کنید. مدیریت Interfaceها از صفحه AmneziaWG نیز امکان‌پذیر است.</li>
<li>پورت UDP را در Firewall سرور و Firewall ارائه‌دهنده VPS باز کنید. یک Peer آزمایشی بسازید و فایل <code>.conf</code> یا QR Code را با کلاینت سازگار با نسخه AWG انتخاب‌شده امتحان کنید. قبل از ساخت Peerهای بیشتر، هم Handshake و هم عبور واقعی ترافیک را بررسی کنید.</li>
</ol>

<h4 dir="rtl" align="right">رفع مشکلات احتمالی</h4>

<ul dir="rtl" align="right">
<li><b>خطا هنگام Install یا Verify:</b> از بخش AmneziaWG → Diagnostics، دستور مربوط به Journal را کپی کرده و از طریق SSH روی همان سرور اجرا کنید. با توجه به Log، دسترسی به منابع دانلود، پیش‌نیازهای Build و سازگاری Kernel را بررسی کنید. پس از رفع مشکل دوباره Verify را اجرا کنید و پیش از ساخت Interface، از موفقیت آن مطمئن شوید.</li>
<li><b>گزینه AWG در New interface فعال نیست:</b> سرور انتخاب‌شده، وضعیت Verify در Runtime و در مورد نود، پشتیبانی از مدیریت Peerهای AWG را بررسی کنید.</li>
<li><b>کلاینت متصل نمی‌شود:</b> وضعیت Interface، پورت UDP، Firewall، Endpoint و سازگاری نسخه کلاینت را بررسی کنید. از Log و Diagnostics همان Interface کمک بگیرید. اگر Handshake برقرار است اما اینترنت کار نمی‌کند، تنظیمات Forwarding، Routing، NAT و DNS را بررسی کنید. برای دستگاه‌های مختلف از کلید Peer جداگانه استفاده کنید.</li>
<li><b>تغییر نسخه یا حذف Runtime:</b> ابتدا Interfaceهای AWG را متوقف کرده و اجرای خودکار آن‌ها هنگام Boot را غیرفعال کنید. از تنظیمات Backup بگیرید و تا زمانی که Interfaceهای قبلی وجود دارند، نسخه AWG را تغییر ندهید. برای بازیابی، نسخه سازگار قبلی را نصب و Verify کنید یا در صورت وجود از Roll back runtime استفاده کنید.</li>
</ul>

<p dir="rtl" align="right"><strong>AmneziaWG روی نودها (Remote AWG):</strong> نصب Runtime روی نودهای سازگار امکان‌پذیر است؛ اما مدیریت Peerهای AWG روی نود همچنان آزمایشی است و به‌صورت پیش‌فرض فعال نیست. روی نود آزمایشی، <code dir="ltr">WG_NODE_AWG_PILOT=1</code> را در Environment سرویس Agent و <code dir="ltr">WG_PANEL_REMOTE_AWG_NODES=7</code> را در Environment تمام سرویس‌های مرتبط پنل مرکزی تنظیم کنید (به‌جای عدد 7، ID نود موردنظر را وارد کنید). سرویس‌های مربوط را Restart کنید و پیش از ساخت Peer، قابلیت‌های نود را بررسی کنید. تا زمانی که ساخت Peer، محاسبه مصرف و انقضای Subscription را آزمایش نکرده‌اید، این قابلیت را برای کاربران سرور اصلی فعال نکنید.</p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/security.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; AdGuard — فیلتر DNS و مدیریت Blocklist</strong></summary>

<hr>

<p dir="rtl" align="right">AdGuard برای فیلتر DNS و مسدود کردن تبلیغات، دامنه‌های مخرب و محتوای ناخواسته در اتصال VPN استفاده می‌شود.</p>

<ul dir="rtl" align="right">
<li>ساخت و مدیریت Policy روی سرور اصلی و نودهای سازگار و انتخاب Interfaceها و Targetهای موردنظر.</li>
<li><strong>Security DNS:</strong> مسدود کردن دامنه‌های مخرب از طریق DNS.</li>
<li><strong>Family DNS:</strong> محدود کردن محتوای نامناسب بدون نیاز به نصب Blocklist روی سرور.</li>
<li><strong>Blocklists:</strong> استفاده از لیست‌های مسدودسازی روی سرور؛ برای مثال می‌توانید Ads و Adult را هم‌زمان در یک Policy انتخاب کنید.</li>
<li>امکان Pause، Resume و Remove هر Policy به‌صورت مستقل، بدون تغییر Policyهای دیگر یا دسترسی نمایندگان فروش.</li>
<li>نمایش وضعیت AdGuard، پیشرفت عملیات و جزئیات خطا در بخش Diagnostics.</li>
</ul>

<h4 dir="rtl" align="right">راه‌اندازی و نکات استفاده</h4>

<ul dir="rtl" align="right">
<li>برای نصب یا به‌روزرسانی کنترلر، سرور اصلی یا نود موردنظر را انتخاب کنید و از بخش <bdi dir="ltr">AdGuard → Review setup</bdi> اقدام کنید. به‌روزرسانی پنل به‌تنهایی کنترلر AdGuard را به‌روزرسانی نمی‌کند. بهتر است این کار را در زمانی انجام دهید که اختلال احتمالی برای کاربران مشکلی ایجاد نکند.</li>
<li>در VPSهایی با RAM محدود، از Blocklistهای سبک‌تر استفاده کنید. پیش از اعمال Policy، میزان RAM در دسترس سرور و اعتبار Blocklistها بررسی می‌شود. میزان مصرف حافظه تقریبی است. اگر RAM کافی نباشد و Policy جدید رد شود، Policy قبلی فعال می‌ماند.</li>
<li>با Pause، فیلتر همان Policy موقتاً متوقف می‌شود و تنظیمات و Targetهای آن باقی می‌مانند. با Resume می‌توانید دوباره آن را فعال کنید. در صورت انتخاب Remove، Policy و تنظیمات مربوط به آن پس از تأیید موفق عملیات حذف می‌شوند. اگر حذف موفق نشود، تنظیمات ذخیره‌شده باقی می‌مانند.</li>
<li>قبل از استفاده برای کاربران اصلی، روی یک سرور آزمایشی بررسی کنید که DNS برای دامنه‌های مجاز و مسدودشده از طریق UDP و TCP درست عمل می‌کند. اگر هنوز نتیجه عملیات مشخص نیست، وضعیت همان عملیات را پیگیری کنید و درخواست Apply دیگری نفرستید.</li>
</ul>

<hr>

</details>


<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/subscriptions.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; اشتراک‌ها (Subscriptions)</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ترکیب Configهای چند Interface در سرور اصلی و نودها در یک Subscription؛ با امکان انتخاب Peer موجود یا ساخت Peer جدید.</li>
<li>حجم و مدت اعتبار مشترک، Profile، مدیریت جداگانه Config هر اتصال و دانلود تکی یا گروهی همراه با QR Code.</li>
<li>صفحه اختصاصی Subscription با نمایش وضعیت، حجم و زمان باقی‌مانده و راه‌های ارتباط با پشتیبانی.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/portal.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; طراحی Template و صفحات اختصاصی کاربران</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>طراحی صفحات اختصاصی Peer و Subscription با پیش‌نمایش زنده در موبایل و دسکتاپ.</li>
<li>شخصی‌سازی Layout، رنگ، لوگو، فونت، پس‌زمینه، انیمیشن، ترتیب بخش‌ها و نحوه نمایش آمار و Configها.</li>
<li>Template اختصاصی کاربران و نمایندگان بر اساس مجوزهای دسترسی؛ امکان افزودن راه‌های ارتباط با پشتیبانی شامل تلگرام، واتس‌اپ، تلفن، ایمیل، وب‌سایت و اینستاگرام.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/nodes.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مدیریت نودها (Nodes)</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>اتصال چند نود با API Key مستقل، Test Connection، نمایش وضعیت آنلاین، آفلاین یا غیرفعال، جست‌وجو و فیلتر.</li>
<li>مدیریت Peerها، Interfaceها، Subscriptionها و منابع نمایندگان فروش روی نودهای سازگار.</li>
<li>دسترسی مستقیم به Runtime، Diagnostics و تاریخچه عملیات؛ نصب و به‌روزرسانی با Releaseهای امضاشده و هماهنگ با پنل مرکزی.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/reseller.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; نمایندگان فروش و پلن‌ها (Resellers)</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ایجاد مستقیم حساب یا پس از تأیید خرید؛ تعیین قیمت، واحد پول، مدت اعتبار، حجم مشترک، تعداد Peer و Subscription و Interfaceهای مجاز.</li>
<li>تعیین دسترسی‌های Workspace و ربات تلگرام، تنظیم Endpoint و شبکه داخلی، محدودیت تعداد درخواست‌ها و تعداد عملیات گروهی.</li>
<li>تمدید یا تعلیق حساب، مشاهده مشتریان هر نماینده و فیلتر کاربران بر اساس مالکیت؛ با حفظ دسترسی مدیر به Interfaceها.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/workspace.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; پنل اختصاصی نمایندگان (Reseller Workspace)</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>لینک ورود و داشبورد اختصاصی، مدیریت منابع، صفحات Peers و Subscriptions با طراحی هماهنگ با پنل اصلی.</li>
<li>مدیریت مشتریان، ساخت تکی و گروهی، Config، QR Code، Profile و Portal بر اساس مجوزهای تعیین‌شده برای حساب.</li>
<li>جداسازی اطلاعات و مالکیت مشتریان، گزارش فعالیت مستقل، احراز هویت دومرحله‌ای (2FA)، Recovery Code، Application Key و Backup رمزنگاری‌شده.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/telegram.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; ربات‌های تلگرام و Plan Shop</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ربات ادمین برای مدیریت Peerهای سرور اصلی و نودها، Config، QR Code، Profile و اعلان‌های پنل؛ با پشتیبانی از چند ادمین.</li>
<li>ربات اختصاصی نماینده با Token مستقل، مدیریت مشتریان بر اساس دسترسی‌ها و پیگیری عملیات در صف پردازش.</li>
<li>ربات Plan Shop برای نمایش پلن‌ها، ثبت سفارش و تمدید، ارسال رسید، تأیید دستی پرداخت و تحویل حساب.</li>
<li>مدیریت اتصال ربات، تنظیمات اعلان‌ها و ارسال مجدد پیام‌ها؛ پشتیبانی از فارسی و انگلیسی در ربات نماینده و Plan Shop.</li>
<li>توقف ربات بدون حذف Token و امکان Restart یا Resume با Token ذخیره‌شده. در Plan Shop تا زمانی که Token ذخیره نشده است، این کنترل‌ها غیرفعال‌اند. ارسال اعلان و اجرای ربات دو تنظیم مستقل هستند.</li>
<li>دسترسی اعضای Team به ربات ادمین در گفت‌وگوی خصوصی، تنها با فعال‌سازی دسترسی از سوی مدیر، ثبت Telegram User ID عددی و تعیین مجوزهای مشخص امکان‌پذیر است. دانستن ID به‌تنهایی مجوز ورود محسوب نمی‌شود.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/api.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مستندات و امکانات API</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>مستندات API درون پنل، OpenAPI و نمونه درخواست با cURL، Python، Node.js و PHP.</li>
<li>Application Key مستقل با Scope، زمان انقضا، IP/CIDR Allowlist، سقف تعداد درخواست‌ها و امکان Rotate یا Revoke کلید.</li>
<li>کنترل مجوزها و مالکیت اطلاعات نمایندگان در سمت سرور؛ امکان اتصال ربات‌ها و برنامه‌های سفارشی.</li>
<li>فایل‌های <a href="static/openapi/native.json">Native routes</a>، <a href="static/openapi/node.json">Node routes</a>، <a href="static/openapi/bot-apps.json">Application OpenAPI</a> و <a href="static/openapi/route-inventory.json">Route inventory</a>. برای نمونه‌ها و محدودیت‌های دسترسی به <a href="README.en.md#api-usage-and-limits">راهنمای فنی API</a> و API Docs داخل پنل مراجعه کنید.</li>
<li>برای عملیات خودکار از HTTPS و کلید دارای Scope مناسب استفاده کنید. توکن تلگرام جایگزین API Key پنل نیست. پاسخ 202 به معنای پذیرش درخواست است، نه پایان عملیات.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/database.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; PostgreSQL و Background Workers</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>PostgreSQL به‌عنوان پایگاه داده اصلی، همراه با سرویس‌های مستقل Web، Admin Bot، Reseller Bot، Plan Shop، Provisioning و Usage Monitor.</li>
<li>صف پردازش Provisioning، تاریخچه عملیات و ثبت نتیجه آن‌ها برای جلوگیری از اجرای دوباره درخواست‌هایی که وضعیتشان هنوز مشخص نیست.</li>
<li>ابزار Migrate از SQLite، به‌روزرسانی هنگام راه‌اندازی، مدیریت PostgreSQL و بررسی وضعیت سرویس‌ها.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/backup.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Backup، Restore و Logs</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>Backup دستی و زمان‌بندی‌شده از پایگاه داده، تنظیمات و Configهای پشتیبانی‌شده؛ امکان دانلود و ارسال به تلگرام مطابق تنظیمات.</li>
<li>Backup رمزنگاری‌شده ادمین با AES-256-GCM و Backup مستقل نمایندگان؛ بررسی فایل‌های پشتیبان و تاریخچه Restore.</li>
<li>بازیابی تنظیمات و Restore آفلاین PostgreSQL در مواردی که پنل پشتیبانی می‌کند؛ بازیابی نود نیازمند بررسی جداگانه است.</li>
<li>Logهای پنل، تلگرام، Interface، نمایندگان و عملیات با جست‌وجو، فیلتر، Auto Refresh و خروجی گرفتن در قالب‌های پشتیبانی‌شده.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/security.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; امنیت و کنترل ترافیک</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>مدیریت Traffic Policy با nftables بر اساس Domain، IP/CIDR و کشور؛ Policy Check و شمارنده ترافیک مسدودشده.</li>
<li>HTTP Security Monitor، مسدودسازی موقت، تعیین Trusted CIDR و اعلان‌های امنیتی.</li>
<li>احراز هویت دومرحله‌ای با TOTP، Recovery Code، HTTPS، HSTS، Trusted Proxy/Host، CSRF و کنترل دسترسی.</li>
<li>حساب‌های Team با دسترسی‌های مشخص، Shield برای امنیت ورود و Sessionها، و Finance برای گزارش فروش، هزینه‌ها و سود تخمینی.</li>
<li>QoS برای کنترل سرعت Interfaceهای محلی WireGuard و AmneziaWG، کاربران و سقف سرعت نمایندگان در مواردی که پنل پشتیبانی می‌کند.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/settings.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Settings، Update Center و CLI</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>تنظیم Port، Worker، Thread، Timeout، Endpoint، تنظیمات منطقه‌ای و راه‌اندازی مجدد سرویس‌ها.</li>
<li>به‌روزرسانی پنل و نود با Signed Release، بررسی امضا و Checksum، نمایش پیشرفت، Code Snapshot و بازیابی در مواردی که پنل پشتیبانی می‌کند.</li>
<li>ابزار مستقل CLI برای نصب، مدیریت Runtime و سرویس‌ها و بررسی وضعیت PostgreSQL و نودها.</li>
</ul>

<hr>

</details>

<h2 dir="rtl" align="right">تصاویر پنل</h2>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong>Nova — نمای جدید پنل</strong></summary>

<hr>

<p dir="rtl" align="right">Nova رابط کاربری پیش‌فرض پنل است و از حالت روشن، تاریک و خودکار پشتیبانی می‌کند. تصاویر زیر با داده‌های آزمایشی تهیه شده‌اند.</p>

<p align="center"><strong>AdGuard — حالت روشن</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-light.png"><img src="docs/screenshots/nova-adguard-light.png" alt="AdGuard — light mode"></a></p>

<p align="center"><strong>AdGuard — حالت تاریک</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-dark.png"><img src="docs/screenshots/nova-adguard-dark.png" alt="AdGuard — dark mode"></a></p>

<p align="center"><strong>نگهداری و راه‌اندازی AdGuard</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-maintenance.png"><img src="docs/screenshots/nova-adguard-maintenance.png" alt="AdGuard maintenance"></a></p>

<p align="center"><strong>توقف موقت Policy و وضعیت عملیات</strong></p>
<p align="center"><a href="docs/screenshots/nova-adguard-paused.png"><img src="docs/screenshots/nova-adguard-paused.png" alt="Individual policy pause and controller result"></a></p>

<p align="center"><strong>Panel Center و Diagnostics</strong></p>
<p align="center"><a href="docs/screenshots/panel-center-dark.png"><img src="docs/screenshots/panel-center-dark.png" alt="Panel Center diagnostics"></a></p>

<p align="center"><strong>مستندات API</strong></p>
<p align="center"><a href="docs/screenshots/nova-api-light.png"><img src="docs/screenshots/nova-api-light.png" alt="API documentation"></a></p>

<p align="center"><strong>Reseller Workspace — AdGuard</strong></p>
<p align="center"><a href="docs/screenshots/nova-reseller-dark.png"><img src="docs/screenshots/nova-reseller-dark.png" alt="Reseller workspace — AdGuard"></a></p>

<p align="center"><strong>نمای موبایل Reseller Workspace</strong></p>
<p align="center"><a href="docs/screenshots/nova-reseller-mobile.png"><img src="docs/screenshots/nova-reseller-mobile.png" alt="Reseller workspace — mobile"></a></p>

<p align="center"><strong>منوی کناری Nova — حالت روشن</strong></p>
<p align="center"><a href="docs/screenshots/nova-sidebar-light.png"><img src="docs/screenshots/nova-sidebar-light.png" alt="Nova sidebar — light mode"></a></p>

<p align="center"><strong>منوی کناری Nova — حالت جمع‌شده</strong></p>
<p align="center"><a href="docs/screenshots/nova-sidebar-collapsed.png"><img src="docs/screenshots/nova-sidebar-collapsed.png" alt="Nova collapsed sidebar"></a></p>

<hr>

</details>


<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/modern.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Modern — تصاویر نسخه‌های پیشین</strong></summary>

<hr>

<p align="center"><strong>داشبورد</strong></p>
<p align="center"><img src="docs/screenshots/modern-dashboard.png" alt="Dashboard" width="900"></p>

<p align="center"><strong>مدیریت Peerها</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers.png" alt="Peers" width="900"></p>

<p align="center"><strong>ساخت Interface با WireGuard</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers-create-interface.png" alt="WireGuard interface creation" width="900"></p>

<p align="center"><strong>ساخت Interface با AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers-create-awg-interface.png" alt="AmneziaWG interface creation" width="900"></p>

<p align="center"><strong>اشتراک‌ها</strong></p>
<p align="center"><img src="docs/screenshots/modern-subscriptions.png" alt="Subscriptions" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/legacy.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Legacy — تصاویر نسخه‌های پیشین</strong></summary>

<hr>

<p align="center"><strong>داشبورد</strong></p>
<p align="center"><img src="docs/screenshots/legacy-dashboard.png" alt="Dashboard" width="900"></p>

<p align="center"><strong>مدیریت Peerها</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers.png" alt="Peers" width="900"></p>

<p align="center"><strong>ساخت Interface با WireGuard</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers-create-interface.png" alt="WireGuard interface creation" width="900"></p>

<p align="center"><strong>ساخت Interface با AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers-create-awg-interface.png" alt="AmneziaWG interface creation" width="900"></p>

<p align="center"><strong>اشتراک‌ها</strong></p>
<p align="center"><img src="docs/screenshots/legacy-subscriptions.png" alt="Subscriptions" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/nodes.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مدیریت نودها، AWG و تنظیمات</strong></summary>

<hr>

<p align="center"><strong>زیرساخت و نودها</strong></p>
<p align="center"><img src="docs/screenshots/nodes.png" alt="Infrastructure / Nodes" width="900"></p>

<p align="center"><strong>AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/amneziawg.png" alt="AmneziaWG" width="900"></p>

<p align="center"><strong>پلن‌های نمایندگان فروش</strong></p>
<p align="center"><img src="docs/screenshots/reseller-plans.png" alt="Reseller plans" width="900"></p>

<p align="center"><strong>Panel Center</strong></p>
<p align="center"><img src="docs/screenshots/operations.png" alt="Panel Center" width="900"></p>

<p align="center"><strong>Backup و Restore</strong></p>
<p align="center"><img src="docs/screenshots/backup.png" alt="Backup &amp; restore" width="900"></p>

<p align="center"><strong>تنظیمات تلگرام</strong></p>
<p align="center"><img src="docs/screenshots/telegram-settings.png" alt="Telegram settings" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/bot.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; ربات تلگرام مدیر</strong></summary>

<hr>

<p align="center"><strong>انگلیسی</strong></p>
<p align="center"><img src="docs/screenshots/admin-bot-en.png" alt="English" width="390"></p>

<p align="center"><strong>فارسی</strong></p>
<p align="center"><img src="docs/screenshots/admin-bot-fa.png" alt="فارسی" width="390"></p>

<hr>

</details>

<p align="center"><a href="LICENSE">License</a> · <a href="README.en.md">English</a></p>
