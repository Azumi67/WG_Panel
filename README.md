<h1 align="center" dir="ltr"><img src="https://github.com/Azumi67/PrivateIP-Tunnel/assets/119934376/a064577c-9302-4f43-b3bf-3d4f84245a6f" alt="Flower" width="40" align="absmiddle">&nbsp; WG Panel — v4.0.0</h1>

<p align="center" dir="ltr"><a href="README.md">فارسی</a> · <a href="README.en.md">English</a> · <a href="https://github.com/Azumi67/WG_Panel/releases">Releases</a> · <a href="https://github.com/Azumi67/WG_Panel/issues">Issues</a> · <a href="LICENSE">License</a></p>

<p align="center"><a href="https://github.com/Azumi67/WG_Panel/releases"><img src="https://img.shields.io/badge/Release-4.0.0-blue?logo=github" alt="Release 4.0.0"></a> <img src="https://img.shields.io/badge/WireGuard-AmneziaWG-88171A?logo=wireguard" alt="WireGuard and AmneziaWG"> <img src="https://img.shields.io/badge/Database-PostgreSQL-336791?logo=postgresql&amp;logoColor=white" alt="PostgreSQL"></p>

<p dir="rtl" align="right">پنل تحت وب برای مدیریت متمرکز WireGuard و AmneziaWG، کاربران، اشتراک‌ها، Nodeها، Resellerها و ربات‌های Telegram بر پایه PostgreSQL.</p>

<p dir="rtl" align="right"><strong><img src="docs/readme-icons/notice.svg" width="20" height="20" align="absmiddle" alt="">&nbsp; قبل از Update:</strong> از سرور Snapshot و Backup بگیرید و نسخه جدید را ابتدا روی یک VPS آزمایشی تست کنید.</p>

<h3 dir="rtl" align="right"><img src="docs/readme-icons/release.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; تازه‌های نسخه 4.0.0</h3>

<ul dir="rtl" align="right">
<li>پشتیبانی از <bdi dir="ltr">AmneziaWG 2.0 / 3.1</bdi> و نصب اختیاری AWG از طریق Setup پنل و Node.</li>
<li>فرم جدید ساخت Interface با امکان انتخاب WireGuard یا AmneziaWG در هر دو Layout.</li>
<li>بهبود مدیریت Nodeها، Runtime و Diagnostics و بررسی اصالت Release هنگام نصب و Update.</li>
<li>پشتیبانی از <bdi dir="ltr">Encrypted Backup (AES-256-GCM)</bdi> و تاریخچه Restore.</li>
<li>بهبود مدیریت Peerها، صفحات کاربران و Subscription، ربات‌های Telegram و نمایش اطلاعات در موبایل.</li>
</ul>

<p dir="rtl" align="right"><a href="https://github.com/Azumi67/WG_Panel/releases">مشاهده تغییرات کامل نسخه در Releases</a></p>

<h2 dir="rtl" align="right">شروع کار</h2>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/install.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; نصب Panel و Node</strong></summary>

<hr>

<p dir="rtl" align="right">برای نصب جدید روی Ubuntu یا Debian نیازی به Clone کردن پروژه نیست. اسکریپت نصب، فایل‌های Release را از GitHub دریافت و پس از بررسی Signature و SHA-256، Source را نصب می‌کند و منوی Setup را باز می‌کند. ابتدا پیش‌نیازها را نصب کنید و Public Key را از منبع معتبر پروژه دریافت کنید.</p>

<div dir="ltr" align="left">

```bash
sudo apt-get update
sudo apt-get install -y curl python3 openssl ca-certificates
```

</div>

<p dir="rtl" align="right">فایل <code dir="ltr">update-public-key.pem</code> را از <a href="https://github.com/Azumi67/WG_Panel/releases">Releases</a> دریافت کنید (در صورت انتشار توسط Maintainer). Fingerprint زیر را با Fingerprint اعلام‌شده از یک مسیر معتبر و مستقل مقایسه کنید:</p>

<div dir="ltr" align="left">

```bash
openssl pkey -pubin -in update-public-key.pem -outform DER | sha256sum
```

</div>

<p dir="rtl" align="right">پس از تطبیق Fingerprint، Public Key را روی سرور نصب کنید:</p>

<div dir="ltr" align="left">

```bash
sudo install -d -o root -g root -m 0755 /etc/wgpanel
sudo install -o root -g root -m 0644 update-public-key.pem /etc/wgpanel/update-public-key.pem
```

</div>

<p dir="rtl" align="right"><b>نکته:</b> نصب آنلاین زمانی قابل استفاده است که Tag نسخه 4.0.0 و هر سه فایل Release (<code dir="ltr">wgpanel-release.zip</code>، <code dir="ltr">wgpanel-release.json</code> و <code dir="ltr">wgpanel-release.sig</code>) در GitHub منتشر شده باشند.</p>

<h4 dir="rtl" align="right">نصب پنل</h4>

<p dir="rtl" align="right">اگر نصب تازه است و دیتابیس اختصاصی ندارید، ابتدا PostgreSQL را آماده کنید:</p>

<div dir="ltr" align="left">

```bash
sudo apt-get install -y postgresql postgresql-client
sudo systemctl enable --now postgresql
sudo -u postgres createuser --pwprompt wgpanel
sudo -u postgres createdb --owner=wgpanel wgpanel
```

</div>

<p dir="rtl" align="right">در Setup، مقدار <code dir="ltr">DATABASE_URL</code> را مطابق نمونه زیر وارد کنید. به‌جای <code dir="ltr">ENCODED_PASSWORD</code>، رمز دیتابیس را به‌صورت URL-encoded بنویسید.</p>

<div dir="ltr" align="left">

```ini
DATABASE_URL=postgresql+psycopg://wgpanel:ENCODED_PASSWORD@127.0.0.1:5432/wgpanel
```

</div>

<p dir="rtl" align="right">برای دانلود مستقیم اسکریپت نسخه 4.0.0 و نصب پنل، بدون Clone کردن پروژه:</p>

<div dir="ltr" align="left">

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v4.0.0/wg.sh \
  -o wg.sh
```

</div>

<p dir="rtl" align="right">قبل از اجرا با دسترسی root، اسکریپت را با Source بررسی‌شده همان Release مطابقت دهید. سپس اجرا کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./wg.sh --target v4.0.0
```

</div>

<p dir="rtl" align="right">روش جایگزین برای نصب Offline: <code dir="ltr">wgpanel-release.zip</code>، <code dir="ltr">wgpanel-release.json</code> و <code dir="ltr">wgpanel-release.sig</code> را کنار هم قرار دهید و اجرا کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./wg.sh --archive ./wgpanel-release.zip
```

</div>

<p dir="rtl" align="right">در منوی اصلی گزینه <bdi dir="ltr">2) Install &amp; setup</bdi> و سپس <bdi dir="ltr">1) Full installation</bdi> را انتخاب کنید. مراحل نصب Dependencies، انتخاب مسیر پروژه، تنظیم Environment، WireGuard، Panel، Runtime و Service را انجام دهید. نصب Admin Bot و AmneziaWG اختیاری است.</p>

<p dir="rtl" align="right">برای نصب AWG در پایان Setup، به سؤال <bdi dir="ltr">Optional: Install and verify AmneziaWG runtime now?</bdi> پاسخ Yes بدهید و AWG 2.0 یا AWG 3.1 را انتخاب کنید. نتیجه Install &amp; Verify را در صفحه AmneziaWG یا Diagnostics بررسی کنید.</p>

<p dir="rtl" align="right">برای ورود مجدد به منو:</p>

<div dir="ltr" align="left">

```bash
sudo wgpanel
```

</div>

<p dir="rtl" align="right">برای نصب جداگانه AWG: <bdi dir="ltr">2) Install &amp; setup → 8) AmneziaWG runtime</bdi>. اگر Setup ناقص ماند، اسکریپت Bootstrap را دوباره روی مسیر موجود اجرا نکنید؛ از همین CLI ادامه دهید.</p>

<h4 dir="rtl" align="right">نصب Node</h4>

<p dir="rtl" align="right">روی سرور Node هم پیش‌نیازها و Public Key را طبق بخش بالا آماده کنید. برای دانلود مستقیم اسکریپت Node:</p>

<div dir="ltr" align="left">

```bash
curl --fail --location --proto '=https' \
  https://raw.githubusercontent.com/Azumi67/WG_Panel/refs/tags/v4.0.0/agent/node.sh \
  -o node.sh
```

</div>

<p dir="rtl" align="right">پس از بررسی اسکریپت، آن را اجرا کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./node.sh --target v4.0.0
```

</div>

<p dir="rtl" align="right">یا برای نصب با فایل‌های Release:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./node.sh --archive ./wgpanel-release.zip
```

</div>

<p dir="rtl" align="right">در CLI گزینه <bdi dir="ltr">2) Install &amp; setup</bdi> را باز کنید؛ ابتدا گزینه 1 برای انتخاب Source و نصب Dependencies، سپس گزینه 2 برای WireGuard، Environment، TLS و Service. در پایان می‌توانید AmneziaWG را هم نصب کنید یا بعداً از گزینه 3 همان منو استفاده کنید.</p>

<div dir="ltr" align="left">

```bash
sudo wgnode
```

</div>

<p dir="rtl" align="right">پس از نصب، از بخش Nodes پنل، Base URL و API Key مربوط به Node را وارد کنید و Test Connection را بزنید. برای نصب Node نیازی به ایجاد دیتابیس PostgreSQL روی آن سرور نیست.</p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/update.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Update و Migrate</strong></summary>

<hr>

<p dir="rtl" align="right">از بخش <bdi dir="ltr">Update Center</bdi>، نسخه جدید پنل را انتخاب و Update کنید. برای Nodeهای سازگار نیز از همان صفحه Update هر Node یا <bdi dir="ltr">Update all available</bdi> را انتخاب کنید. Update Center بررسی Release، دانلود و نصب نسخه جدید و Restart سرویس‌های مربوطه را انجام می‌دهد؛ پس از پایان، وضعیت سرویس‌ها و اتصال Nodeها را بررسی کنید.</p>

<p dir="rtl" align="right"><b>نکته:</b> این روش برای نصب‌هایی است که از Signed Releases و Public Key معتبر پشتیبانی می‌کنند. برای اولین انتقال از Update Center قدیمی، از فایل‌های Release بررسی‌شده و روش Offline استفاده کنید.</p>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong>Update نسخه‌های قدیمی و Migrate از SQLite</strong></summary>

<hr>

<p dir="rtl" align="right">قبل از شروع، Backup و Snapshot بگیرید. Public Key و فایل‌های Signed Release را طبق بخش نصب آماده کنید و نسخه جدید را در یک مسیر جداگانه که از قبل وجود ندارد Extract کنید:</p>

<div dir="ltr" align="left">

```bash
sudo bash ./wg.sh --archive ./wgpanel-release.zip \
  --source-only --destination /root/wgpanel-4.0.0-source
```

</div>

<p dir="rtl" align="right">اگر هنوز SQLite دارید، در نصب استاندارد Ubuntu/Debian مسیر پنل را در دستورهای زیر تنظیم کنید. ابتدا Check و Inspect را اجرا کنید. در صورت موفقیت، دستور آخر را اجرا و با <code dir="ltr">MIGRATE</code> تأیید کنید.</p>

<div dir="ltr" align="left">

```bash
cd /root/wgpanel-4.0.0-source
sudo bash migrate.sh --upgrade --project /usr/local/bin/WG_Panel --check
sudo bash migrate.sh --upgrade --project /usr/local/bin/WG_Panel --inspect
sudo bash migrate.sh --upgrade --project /usr/local/bin/WG_Panel
```

</div>

<p dir="rtl" align="right">اگر PostgreSQL دارید، Migrate را تکرار نکنید. برای اولین انتقال Offline، سرویس‌های پنل و Workerها را متوقف و فایل‌های بررسی‌شده برنامه را جایگزین کنید؛ <code dir="ltr">.env</code>، <code dir="ltr">instance/</code>، <code dir="ltr">venv/</code>، دیتابیس، کلیدها و Configهای VPN را حفظ کنید. از Sync با حذف فایل‌ها استفاده نکنید و Release Floor را حذف نکنید. Dependencies و سازگاری دیتابیس را بررسی کنید، سپس ابتدا پنل و پس از موفقیت Workerهای فعال قبلی را Start کنید. برای نصب‌های سفارشی یا Docker، ابتدا روش Update را جداگانه بررسی کنید.</p>

<hr>

</details>

<hr>

</details>

<h2 dir="rtl" align="right">امکانات پنل</h2>

<p dir="rtl" align="right">برای مشاهده امکانات هر بخش، روی عنوان آن کلیک کنید.</p>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/dashboard.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Dashboard و ظاهر پنل</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>نمایش CPU، RAM، Disk، Network، وضعیت Interfaceها، Peerها و Nodeها و مصرف کاربران.</li>
<li>دو Layout به نام Modern و Legacy با حالت‌های Dark، Light و Auto؛ سازگار با موبایل و دسکتاپ.</li>
<li>نمایش وضعیت سرویس‌ها و عملیات، Logs و دسترسی به Settings و Update Center.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/peers.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مدیریت Peer و Interface</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ساخت تکی و Bulk، ویرایش، حذف، فعال و غیرفعال کردن، Reset Usage و Reset Timer در سرور Local و Node.</li>
<li>محدودیت حجم و زمان، شروع زمان از اولین اتصال، Unlimited و نمایش وضعیت اتصال و مصرف.</li>
<li>Config، QR Code، لینک اختصاصی، جست‌وجو، فیلتر، اطلاعات تماس و Profileهای قابل استفاده مجدد.</li>
<li>فرم Compact ساخت Interface با انتخاب WireGuard یا AmneziaWG (AWG پس از Verify موفق Runtime فعال می‌شود)؛ مدیریت Interfaceهای Local و Nodeهای سازگار.</li>
<li>تنظیم DNS، MTU، Keepalive، Allowed IPs، Endpoint، Fixed Client Endpoint، شبکه‌های داخلی و تنظیمات Forward/NAT در مسیرهای پشتیبانی‌شده.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/awg.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; AmneziaWG</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>مدیریت Runtimeهای AWG 2.0 و 3.1، نصب، Verify و Diagnostics از پنل و CLI.</li>
<li>ساخت Interface از Peers پس از Verify موفق Runtime؛ Interface جدید AWG ابتدا در حالت Stopped است.</li>
<li>Config و QR متناسب با پروتکل و لینک کلاینت سازگار در Portal؛ امکان استفاده از WG و AWG در Subscriptionهای پشتیبانی‌شده.</li>
<li>Remote AWG Customer Management و Outage Guard در حالت آزمایشی (Experimental) هستند.</li>
</ul>

<h4 dir="rtl" align="right">نصب AmneziaWG و ساخت Interface</h4>

<p dir="rtl" align="right">برای نصب از CLI: <bdi dir="ltr">sudo wgpanel → 2) Install &amp; setup → 8) AmneziaWG runtime</bdi>. در زمان Full installation نیز این گزینه در دسترس است.</p>

<ol dir="rtl" align="right">
<li>از منوی پنل وارد <b>AmneziaWG</b> شوید و در قسمت انتخاب سرور، Local یا Node مورد نظر را انتخاب کنید. سرور باید از نصب استاندارد Linux با systemd پشتیبانی کند.</li>
<li>روی <b>Runtime</b> کلیک کنید، AWG 2.0 یا AWG 3.1 را انتخاب کنید، تیک تأیید را بزنید و <b>Install &amp; verify</b> را اجرا کنید. منتظر بمانید تا عملیات نصب کامل و Runtime تأیید شود. روی هر سرور فقط یک نسخه AWG قابل نصب است و Interfaceهای فعلی WireGuard تغییری نمی‌کنند.</li>
<li>از بخش <b>Peers → New interface</b>، گزینه AmneziaWG را انتخاب کنید. نام Interface، یک Subnet خصوصی بدون تداخل و یک UDP Port آزاد وارد کنید. Interface ابتدا در حالت Stopped ساخته می‌شود؛ پس از بررسی آن را Start کنید. مدیریت Interface از صفحه AmneziaWG نیز امکان‌پذیر است.</li>
<li>پورت UDP را در Firewall سرور و تنظیمات Firewall سرویس‌دهنده VPS باز کنید. یک Peer آزمایشی بسازید و فایل <code>.conf</code> یا QR Code را با کلاینت سازگار با نسخه انتخاب‌شده AWG امتحان کنید. قبل از ساخت کاربران بیشتر، هم Handshake و هم عبور ترافیک را بررسی کنید.</li>
</ol>

<h4 dir="rtl" align="right">رفع مشکلات احتمالی</h4>

<ul dir="rtl" align="right">
<li><b>خطا در Install یا Verify:</b> از بخش AmneziaWG → Diagnostics، دستور مربوط به Journal را کپی کرده و روی همان سرور از طریق SSH اجرا کنید. با توجه به Log، دسترسی به منابع دانلود، Build Dependencies و سازگاری Kernel را بررسی کنید. پس از رفع مشکل دوباره Verify را اجرا کنید. قبل از ساخت Interface، از موفقیت Verify مطمئن شوید.</li>
<li><b>گزینه AWG در New interface فعال نیست:</b> سرور انتخاب‌شده، وضعیت Verify و در مورد Node، قابلیت مدیریت کاربران AWG را بررسی کنید.</li>
<li><b>کلاینت متصل نمی‌شود:</b> وضعیت Interface، پورت UDP، Firewall، Endpoint و سازگاری نسخه کلاینت را بررسی کنید. از Log و Diagnostics همان Interface کمک بگیرید. اگر Handshake برقرار است ولی اینترنت کار نمی‌کند، Forwarding، Routing، NAT و DNS را بررسی کنید. برای کلاینت‌های مختلف از Peer Key جداگانه استفاده کنید.</li>
<li><b>تغییر نسخه یا حذف Runtime:</b> ابتدا Interfaceهای AWG را Stop کنید و اجرای خودکار آن‌ها هنگام Boot را غیرفعال کنید. از تنظیمات Backup بگیرید و تا زمانی که Interfaceهای قبلی وجود دارند، نسخه AWG را تغییر ندهید. برای بازیابی، نسخه سازگار قبلی را نصب و Verify کنید یا در صورت وجود از Roll back runtime استفاده کنید.</li>
</ul>

<p dir="rtl" align="right"><strong>Remote AWG:</strong> نصب Runtime روی Nodeهای سازگار امکان‌پذیر است، اما مدیریت کاربران Remote AWG هنوز آزمایشی است و به‌صورت پیش‌فرض فعال نیست. برای تست روی Node آزمایشی، <code dir="ltr">WG_NODE_AWG_PILOT=1</code> را در Environment سرویس Agent و <code dir="ltr">WG_PANEL_REMOTE_AWG_NODES=7</code> را در Environment تمام سرویس‌های مرتبط Controller تنظیم کنید (عدد 7 را با ID مربوط به Node جایگزین کنید). سرویس‌های مربوطه را Restart کنید و قبل از ساخت کاربر، قابلیت Node را بررسی کنید. تا زمانی که ساخت کاربران، محاسبه مصرف و انقضای اشتراک را تست نکرده‌اید، آن را برای کاربران سرور اصلی فعال نکنید.</p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/subscriptions.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Subscription و Multi-Location</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ترکیب Configهای چند Interface از سرور Local و Nodeها در یک Subscription؛ انتخاب Peer موجود یا ساخت Peer جدید.</li>
<li>حجم و زمان مشترک، Profile، مدیریت Config هر Location و دانلود تکی یا گروهی به همراه QR Code.</li>
<li>صفحه اختصاصی Subscription با نمایش وضعیت، حجم و زمان باقی‌مانده و راه‌های ارتباط با پشتیبانی.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/portal.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Template Studio و Portal کاربران</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>طراحی صفحات Peer و Subscription با Live Preview در موبایل و دسکتاپ.</li>
<li>شخصی‌سازی Layout، رنگ، لوگو، فونت، Background، Animation، ترتیب بخش‌ها و نمایش آمار و Configها.</li>
<li>Template اختصاصی کاربران و Resellerها بر اساس مجوز؛ لینک‌های پشتیبانی Telegram، WhatsApp، تلفن، ایمیل، Website و Instagram.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/nodes.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مدیریت Node</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>اتصال چند Node با API Key مستقل، Test Connection، وضعیت Online/Offline/Disabled، جست‌وجو و فیلتر.</li>
<li>مدیریت Peer، Interface، Subscription و منابع Reseller روی Nodeهای سازگار.</li>
<li>دسترسی مستقیم به Runtime، Diagnostics و History؛ نصب و Update با Signed Release و هماهنگ با Controller.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/reseller.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Reseller و Plan</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>ساخت Account مستقیم یا پس از تأیید خرید؛ قیمت، ارز، مدت، حجم مشترک، تعداد Peer و Subscription و Interfaceهای مجاز.</li>
<li>تعیین مجوزهای Workspace و Telegram، تنظیم Endpoint و Internal Network، Request Budget و Batch Size.</li>
<li>تمدید و تعلیق Account، مشاهده مشتریان هر Reseller و فیلتر کاربران بر اساس مالکیت؛ دسترسی Admin به Interfaceها حفظ می‌شود.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/workspace.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Reseller Workspace</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>لینک ورود و Dashboard اختصاصی، مدیریت منابع و صفحات Peers و Subscriptions هماهنگ با پنل اصلی.</li>
<li>مدیریت مشتریان، ساخت تکی و Bulk، Config، QR، Profile و Portal طبق مجوزهای Account.</li>
<li>جداسازی اطلاعات و مالکیت مشتریان، Activity و Logs مستقل، 2FA، Recovery Codes، Application Key و Encrypted Backup.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/telegram.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Telegram Bots و Plan Shop</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>Admin Bot برای مدیریت کاربران Local و Node، Config، QR Code، Profile و اعلان‌های پنل؛ پشتیبانی از چند Admin.</li>
<li>Reseller Bot با Token مستقل برای هر نماینده، مدیریت مشتریان طبق مجوز و پیگیری عملیات Queue.</li>
<li>Plan Shop Bot برای نمایش Planها، ثبت سفارش و تمدید، ارسال رسید، تأیید دستی پرداخت و تحویل Account.</li>
<li>مدیریت Connection، Notification، Delivery و Retry پیام‌ها؛ فارسی و English در Reseller Bot و Plan Shop.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/api.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Developer API</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>API Docs داخل پنل، OpenAPI و نمونه درخواست با cURL، Python، Node.js و PHP.</li>
<li>Application Key مستقل با Scope، Expiry، IP/CIDR Allowlist، محدودیت درخواست و قابلیت Rotate و Revoke.</li>
<li>کنترل مجوز و مالکیت Reseller در Backend؛ اتصال Bot و Application سفارشی.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/database.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; PostgreSQL و Background Workers</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>PostgreSQL به‌عنوان دیتابیس اصلی و سرویس‌های مستقل Web، Admin Bot، Reseller Bot، Plan Shop، Provisioning و Usage Monitor.</li>
<li>Provisioning Queue، Operation History، ثبت نتیجه عملیات و بررسی درخواست‌های نامطمئن برای جلوگیری از اجرای مجدد ناخواسته.</li>
<li>ابزار Migrate از SQLite، Startup Upgrade، PostgreSQL Manager و بررسی وضعیت سرویس‌ها.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/backup.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Backup، Restore و Logs</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>Backup دستی و زمان‌بندی‌شده از دیتابیس، تنظیمات و Configهای پشتیبانی‌شده؛ دانلود و ارسال به Telegram طبق تنظیمات.</li>
<li>Encrypted Backup ادمین با AES-256-GCM و Backup مستقل Reseller؛ بررسی فایل و تاریخچه Restore.</li>
<li>بازیابی تنظیمات و Restore آفلاین PostgreSQL در مسیرهای پشتیبانی‌شده؛ بازیابی Node نیاز به بررسی جداگانه دارد.</li>
<li>Logs پنل، Telegram، Interface، Reseller و عملیات با جست‌وجو، فیلتر، Auto Refresh و Export در بخش‌های پشتیبانی‌شده.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/security.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Security و Traffic Control</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>Traffic Policy با nftables بر اساس Domain، IP/CIDR و Country؛ Policy Check و شمارنده ترافیک مسدودشده.</li>
<li>HTTP Security Monitor، مسدودسازی موقت، Trusted CIDR و اعلان‌های امنیتی.</li>
<li>2FA با TOTP، Recovery Codes، HTTPS، HSTS، Trusted Proxy/Host، CSRF و کنترل مجوزها.</li>
</ul>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/settings.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Settings، Update Center و CLI</strong></summary>

<hr>

<ul dir="rtl" align="right">
<li>تنظیم Port، Worker، Thread، Timeout، Endpoint، تنظیمات منطقه‌ای و Restart سرویس‌ها.</li>
<li>Update پنل و Node با Signed Release، بررسی Signature و Checksum، نمایش پیشرفت، Code Snapshot و Recovery در مسیرهای پشتیبانی‌شده.</li>
<li>CLI مستقل برای نصب، مدیریت Runtime، سرویس‌ها و بررسی وضعیت PostgreSQL و Node.</li>
</ul>

<hr>

</details>

<h2 dir="rtl" align="right">تصاویر پنل</h2>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/modern.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Modern — نسخه 4.0.0</strong></summary>

<hr>

<p align="center"><strong>Dashboard</strong></p>
<p align="center"><img src="docs/screenshots/modern-dashboard.png" alt="Dashboard" width="900"></p>

<p align="center"><strong>Peers</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers.png" alt="Peers" width="900"></p>

<p align="center"><strong>New interface — WireGuard</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers-create-interface.png" alt="WireGuard interface creation" width="900"></p>

<p align="center"><strong>New interface — AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/modern-peers-create-awg-interface.png" alt="AmneziaWG interface creation" width="900"></p>

<p align="center"><strong>Subscriptions</strong></p>
<p align="center"><img src="docs/screenshots/modern-subscriptions.png" alt="Subscriptions" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/legacy.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Legacy — نسخه 4.0.0</strong></summary>

<hr>

<p align="center"><strong>Dashboard</strong></p>
<p align="center"><img src="docs/screenshots/legacy-dashboard.png" alt="Dashboard" width="900"></p>

<p align="center"><strong>Peers</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers.png" alt="Peers" width="900"></p>

<p align="center"><strong>New interface — WireGuard</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers-create-interface.png" alt="WireGuard interface creation" width="900"></p>

<p align="center"><strong>New interface — AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/legacy-peers-create-awg-interface.png" alt="AmneziaWG interface creation" width="900"></p>

<p align="center"><strong>Subscriptions</strong></p>
<p align="center"><img src="docs/screenshots/legacy-subscriptions.png" alt="Subscriptions" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/nodes.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; مدیریت Node، AWG و تنظیمات</strong></summary>

<hr>

<p align="center"><strong>Infrastructure / Nodes</strong></p>
<p align="center"><img src="docs/screenshots/nodes.png" alt="Infrastructure / Nodes" width="900"></p>

<p align="center"><strong>AmneziaWG</strong></p>
<p align="center"><img src="docs/screenshots/amneziawg.png" alt="AmneziaWG" width="900"></p>

<p align="center"><strong>Reseller plans</strong></p>
<p align="center"><img src="docs/screenshots/reseller-plans.png" alt="Reseller plans" width="900"></p>

<p align="center"><strong>Panel Center</strong></p>
<p align="center"><img src="docs/screenshots/operations.png" alt="Panel Center" width="900"></p>

<p align="center"><strong>Backup &amp; restore</strong></p>
<p align="center"><img src="docs/screenshots/backup.png" alt="Backup &amp; restore" width="900"></p>

<p align="center"><strong>Telegram settings</strong></p>
<p align="center"><img src="docs/screenshots/telegram-settings.png" alt="Telegram settings" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/bot.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; ربات Telegram ادمین</strong></summary>

<hr>

<p align="center"><strong>English</strong></p>
<p align="center"><img src="docs/screenshots/admin-bot-en.png" alt="English" width="390"></p>

<p align="center"><strong>فارسی</strong></p>
<p align="center"><img src="docs/screenshots/admin-bot-fa.png" alt="فارسی" width="390"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/gallery.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Modern — تصاویر نسخه‌های قبلی</strong></summary>

<hr>

<p align="center"><strong>Modern Dashboard</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/e3c6f410-48e1-4287-a3da-269ccc0de78a" alt="Modern Dashboard" width="900"></p>

<p align="center"><strong>Modern Peers</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/357cff7e-d64b-4db0-98ad-8f1ce9410e6a" alt="Modern Peers" width="900"></p>

<p align="center"><strong>Modern Subscriptions</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/edb4936c-4e13-4795-907a-98680d551695" alt="Modern Subscriptions" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/gallery.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Legacy — تصاویر نسخه‌های قبلی</strong></summary>

<hr>

<p align="center"><strong>Legacy Dashboard</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/db92ea88-3b63-4bab-a2f6-5705200799d4" alt="Legacy Dashboard" width="900"></p>

<p align="center"><strong>Legacy Peers</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/903ace8d-88a6-4e88-be49-4c30d7a82f98" alt="Legacy Peers" width="900"></p>

<p align="center"><strong>Legacy Subscriptions</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/e0a23cda-d94a-4c66-a47a-a20f043b8f0f" alt="Legacy Subscriptions" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/settings.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; Logs، Backup و Template</strong></summary>

<hr>

<p align="center"><strong>Logs</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/afc5b0dc-068f-4b9c-b287-d90b7e838881" alt="Logs" width="900"></p>

<p align="center"><strong>Quick &amp; Telegram Backups</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/611cf337-4703-4c2c-987d-e6104b45f51f" alt="Quick &amp; Telegram Backups" width="900"></p>

<p align="center"><strong>Template Settings</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/b2bfc186-ba26-4c5f-b78d-a9889e168060" alt="Template Settings" width="900"></p>

<hr>

</details>

<details dir="rtl" align="right">
<summary dir="rtl" align="right"><strong><img src="docs/readme-icons/bot.svg" width="24" height="24" align="absmiddle" alt="">&nbsp; تنظیمات Telegram و Admin Bot</strong></summary>

<hr>

<p align="center"><strong>Settings — Telegram</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/bc528b71-9225-49f2-aa48-1ec14c56d8db" alt="Settings — Telegram" width="900"></p>

<p align="center"><strong>Settings — Telegram Bot</strong></p>
<p align="center"><img src="https://github.com/user-attachments/assets/a87617da-18e0-4065-b2ed-d38d4322958b" alt="Settings — Telegram Bot" width="900"></p>

<hr>

</details>
