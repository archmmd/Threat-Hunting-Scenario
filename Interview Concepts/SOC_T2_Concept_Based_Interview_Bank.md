# بانک سؤالات مصاحبه Concept-Based برای SOC Analyst T2
## مبتنی بر Network+، CCNA، Security+، Windows/Linux، Red Team، Penetration Testing و دوره‌های SANS

**سطح هدف:** SOC Analyst T2 / Intermediate تا Advanced  
**نوع سؤالات:** Concept-Based، Scenario-Based و How-to-Respond  
**رویکرد:** سنجش درک مفهومی، قدرت تحلیل، تشخیص روابط بین شواهد، تصمیم‌گیری و توانایی توضیح فنی  
**تمرکز SIEM:** مفاهیم Splunk و SIEM در بخش‌های مرتبط؛ بدون الزام به نوشتن SPL، اجرای دستور یا انجام لَب عملی.

> این بانک سؤال برای مصاحبه و ارزیابی دانش طراحی شده است، نه آزمون رسمی یا بازتولید محتوای اختصاصی دوره‌ها. سؤالات بر حوزه‌های دانشی عمومی و سرفصل‌های شناخته‌شده دوره‌های نام‌برده تکیه دارند.

---

# بخش اول — Network+ و CCNA
## مبانی شبکه، پروتکل‌ها و تحلیل ترافیک

### ۱. مدل‌های شبکه و Encapsulation
1. تفاوت مدل OSI و TCP/IP چیست و هرکدام چه کاربردی در تحلیل رخدادهای شبکه دارند؟
2. مفهوم Encapsulation و Decapsulation چیست؟
3. اگر ارتباطی در لایه Application دچار مشکل باشد، چرا بررسی لایه‌های پایین‌تر همچنان اهمیت دارد؟
4. در یک رخداد امنیتی، چگونه از مدل لایه‌ای برای محدود کردن دامنه بررسی استفاده می‌کنی؟

### ۲. TCP، UDP و رفتار ارتباطی
1. تفاوت TCP و UDP از نظر برقراری ارتباط، قابلیت اطمینان و کاربرد چیست؟
2. TCP Three-Way Handshake چه هدفی دارد؟
3. مشاهده تعداد زیادی TCP SYN بدون تکمیل ارتباط می‌تواند نشانه چه رفتارهایی باشد؟
4. چرا صرف مشاهده ترافیک UDP غیرمعمول برای نتیجه‌گیری درباره فعالیت مخرب کافی نیست؟
5. در تحلیل یک ارتباط مشکوک، چه اطلاعاتی درباره مبدأ، مقصد، پورت، زمان و حجم ارتباط اهمیت دارند؟

### ۳. آدرس‌دهی، Subnetting و Routing
1. تفاوت IP خصوصی و عمومی چیست؟
2. Default Gateway چه نقشی در ارتباط شبکه‌ای دارد؟
3. Subnet Mask و CIDR چه مفهومی دارند؟
4. چرا شناخت Subnetها و مسیرهای شبکه در تشخیص Lateral Movement اهمیت دارد؟
5. اگر یک سیستم با آدرسی خارج از محدوده مورد انتظار ارتباط برقرار کند، چه فرضیه‌هایی را بررسی می‌کنی؟

### ۴. DNS و DHCP
1. DNS Resolution چگونه انجام می‌شود و اجزای اصلی این فرایند چیست؟
2. تفاوت رکوردهای A، AAAA، CNAME، MX، NS و TXT چیست؟
3. DHCP چه نقشی در تخصیص پیکربندی شبکه دارد؟
4. چگونه می‌توان از DNS برای Command and Control یا Data Exfiltration سوءاستفاده کرد؟
5. چه تفاوتی میان DNS Tunneling، DNS Spoofing و DNS Cache Poisoning وجود دارد؟

### ۵. ARP، VLAN و Switching
1. ARP چه مسئله‌ای را در شبکه IPv4 حل می‌کند؟
2. ARP Spoofing یا Poisoning چگونه می‌تواند زمینه حمله Man-in-the-Middle را فراهم کند؟
3. VLAN چه هدفی دارد و Segmentation چگونه سطح ریسک را کاهش می‌دهد؟
4. تفاوت Access Port و Trunk Port چیست؟
5. چرا جداسازی منطقی شبکه به‌تنهایی تضمین‌کننده امنیت ارتباطات نیست؟

### ۶. Routing، NAT و ارتباطات بین‌شبکه‌ای
1. تفاوت Routing و Switching چیست؟
2. NAT چه کاربردی دارد و چه محدودیت‌هایی از منظر امنیتی ایجاد می‌کند؟
3. چرا وجود NAT می‌تواند انتساب یک اتصال به دستگاه داخلی مشخص را دشوار کند؟
4. در بررسی یک اتصال خروجی مشکوک، چه نقشی برای Firewall، NAT و Proxy قائل هستی؟
5. تفاوت Route داخلی، Default Route و Static Route چیست؟

### ۷. VPN، تونل‌سازی و دسترسی راه دور
1. تفاوت Site-to-Site VPN و Remote Access VPN چیست؟
2. تونل‌سازی شبکه چه کاربردهای مشروع و مخربی دارد؟
3. چرا استفاده از VPN به‌تنهایی به معنی امن بودن Endpoint نیست؟
4. در بررسی یک ورود VPN غیرعادی، چه اطلاعات هویتی و شبکه‌ای اهمیت دارند؟
5. چگونه استفاده مجاز از VPN را از سوءاستفاده از حساب یا نشست کاربری تفکیک می‌کنی؟

### ۸. حملات و ناهنجاری‌های شبکه
1. تفاوت DoS و DDoS چیست؟
2. مفهوم Reflection و Amplification در حملات شبکه‌ای چیست؟
3. تفاوت Port Scanning، Host Discovery و Service Enumeration چیست؟
4. چه نشانه‌هایی می‌توانند از وجود Beaconing در ترافیک شبکه حکایت کنند؟
5. چرا Baseline ترافیک برای تشخیص Anomaly اهمیت دارد؟

---

# بخش دوم — CompTIA Security+، SANS SEC301 و SEC401
## اصول امنیت، معماری دفاعی و مدیریت ریسک

### ۹. محرمانگی، یکپارچگی و دسترس‌پذیری
1. سه مؤلفه اصلی CIA Triad را توضیح بده.
2. تفاوت Threat، Vulnerability، Exploit و Risk چیست؟
3. آیا وجود یک Vulnerability الزاماً به معنی وجود Risk بحرانی است؟ چرا؟
4. چگونه می‌توان تأثیر یک رخداد را بر Confidentiality، Integrity و Availability ارزیابی کرد؟

### ۱۰. Authentication، Authorization و Accounting
1. تفاوت Authentication و Authorization چیست؟
2. مفهوم Accounting در AAA چیست؟
3. تفاوت MFA، 2FA و Passwordless Authentication چیست؟
4. چرا MFA در برابر تمام انواع حملات هویتی مصونیت ایجاد نمی‌کند؟
5. در یک سناریوی Account Compromise، کدام بخش‌های چرخه هویت را باید بررسی کرد؟

### ۱۱. رمزنگاری و مدیریت کلید
1. تفاوت رمزنگاری Symmetric و Asymmetric چیست؟
2. Hashing چه تفاوتی با Encryption دارد؟
3. Digital Signature چه ویژگی‌هایی را فراهم می‌کند؟
4. تفاوت Certificate، Public Key و Private Key چیست؟
5. چرا ضعف در مدیریت کلید می‌تواند امنیت یک سامانه رمزنگاری‌شده را بی‌اثر کند؟

### ۱۲. کنترل‌های امنیتی و معماری دفاعی
1. تفاوت Preventive، Detective و Corrective Controls چیست؟
2. تفاوت دفاع لایه‌ای (Defense in Depth) و Zero Trust چیست؟
3. اصل Least Privilege چه هدفی دارد؟
4. تفاوت Segmentation و Isolation چیست؟
5. چرا کنترل امنیتی باید هم از نظر اثربخشی و هم از نظر اثر عملیاتی ارزیابی شود؟

### ۱۳. آسیب‌پذیری و مدیریت Patch
1. تفاوت Vulnerability، Misconfiguration و Unsupported Software چیست؟
2. CVE و CVSS چه کاربردهایی دارند و چه محدودیت‌هایی دارند؟
3. چرا CVSS به‌تنهایی برای اولویت‌بندی Patch کافی نیست؟
4. Exploitability، Asset Criticality و Exposure چگونه بر اولویت اصلاح اثر می‌گذارند؟
5. اگر Patch فوری ممکن نباشد، چه نوع کنترل‌های جبرانی قابل بررسی هستند؟

### ۱۴. Malware و روش‌های انتشار
1. تفاوت Virus، Worm، Trojan، Ransomware، Spyware و Rootkit چیست؟
2. تفاوت Malware مبتنی بر فایل و Fileless Techniques چیست؟
3. مفهوم Dropper، Downloader و Loader چیست؟
4. چرا تشخیص Malware صرفاً بر اساس نام فایل یا Hash کافی نیست؟
5. در صورت مشاهده رفتار مشکوک بدون شناسایی قطعی Malware، چگونه باید نتیجه را بیان کرد؟

### ۱۵. امنیت سازمانی و مدیریت ریسک
1. تفاوت Risk Acceptance، Avoidance، Mitigation و Transfer چیست؟
2. مفهوم Business Impact Analysis چیست؟
3. چرا Asset Inventory و طبقه‌بندی اطلاعات برای SOC اهمیت دارند؟
4. تفاوت Policy، Standard، Procedure و Guideline چیست؟
5. چگونه یک تحلیلگر SOC می‌تواند یافته فنی را به ریسک قابل فهم برای مدیریت تبدیل کند؟

---

# بخش سوم — MCSA و Windows Security
## معماری ویندوز، هویت، سرویس‌ها و امنیت میزبان

### ۱۶. معماری و اجزای Windows
1. تفاوت User Mode و Kernel Mode چیست؟
2. نقش Windows Services، Processes و DLLها چیست؟
3. تفاوت Local Account و Domain Account چیست؟
4. چرا شناخت Parent Process و Child Process در تحلیل رخداد اهمیت دارد؟
5. مشاهده یک Process با نام معتبر ویندوز چه چیزی را اثبات می‌کند و چه چیزی را اثبات نمی‌کند؟

### ۱۷. Windows Authentication و Security Architecture
1. نقش LSASS در فرایند احراز هویت ویندوز چیست؟
2. تفاوت SAM و Active Directory چیست؟
3. مفهوم Security Identifier یا SID چیست؟
4. Access Token چه اطلاعات و کاربردی دارد؟
5. تفاوت Privilege و Permission چیست؟

### ۱۸. Active Directory و Domain Services
1. Active Directory چه مسئله‌ای را در مدیریت هویت سازمانی حل می‌کند؟
2. تفاوت Domain، Tree و Forest چیست؟
3. نقش Domain Controller چیست؟
4. تفاوت OU، Group و User Object چیست؟
5. چرا سوءاستفاده از حساب‌های دارای دسترسی بالا می‌تواند دامنه اثر زیادی داشته باشد؟

### ۱۹. Group Policy و مدیریت متمرکز
1. Group Policy چه کاربردی در مدیریت امنیتی سیستم‌های دامنه دارد؟
2. تفاوت Computer Configuration و User Configuration چیست؟
3. چرا تغییر غیرمجاز در GPO می‌تواند نشانه‌ای از Persistence یا Privilege Abuse باشد؟
4. چگونه تغییرات GPO را از فعالیت مدیریتی مجاز تفکیک می‌کنی؟
5. چه ریسک‌هایی در اعمال گسترده یک Policy نادرست وجود دارد؟

### ۲۰. Windows Event Logging و Sysmon
1. تفاوت Windows Security، System و Application Logs چیست؟
2. Sysmon چه نوع دید امنیتی اضافه‌ای فراهم می‌کند؟
3. چرا Event ID باید همراه با فیلدها و Context مربوطه تحلیل شود؟
4. تفاوت Process Creation، Logon و Object Access Events از منظر تحلیل چیست؟
5. چه محدودیت‌هایی در اتکا به Windows Event Logs وجود دارد؟

### ۲۱. Windows Persistence و Privilege
1. Persistence در ویندوز چه مفهومی دارد؟
2. Scheduled Tasks، Services، Registry Run Keys و Startup Locations چگونه می‌توانند برای Persistence استفاده شوند؟
3. تفاوت Privilege Escalation و Lateral Movement چیست؟
4. چرا یک مهاجم ممکن است پس از دستیابی اولیه به دنبال Token یا Credentialهای سطح بالاتر باشد؟
5. چگونه میان تغییرات مدیریتی مجاز و تغییرات مشکوک سیستم تمایز قائل می‌شوی؟

---

# بخش چهارم — LPIC-1 و Linux Security
## مفاهیم سیستم‌عامل، مجوزها، سرویس‌ها و لاگ‌ها

### ۲۲. معماری Linux و مدیریت Process
1. تفاوت Kernel، Shell و User Space چیست؟
2. Process و Thread چه تفاوتی دارند؟
3. مفهوم Parent Process و Child Process در لینوکس چیست؟
4. چرا بررسی زنجیره Processها برای تشخیص اجرای غیرعادی اهمیت دارد؟
5. تفاوت Daemon و سرویس تعاملی چیست؟

### ۲۳. کاربران، گروه‌ها و مجوزها
1. ساختار مالکیت فایل در لینوکس چگونه است؟
2. تفاوت Permissionهای Read، Write و Execute برای Owner، Group و Others چیست؟
3. مفهوم SUID، SGID و Sticky Bit چیست؟
4. چرا فایل دارای SUID می‌تواند از منظر امنیتی حساس باشد؟
5. تفاوت Root، User و Service Account چیست؟

### ۲۴. سرویس‌ها، زمان‌بندی و Persistence
1. نقش systemd و systemd services چیست؟
2. Cron چه کاربردی دارد؟
3. چگونه سرویس‌ها یا Jobهای زمان‌بندی‌شده می‌توانند برای Persistence استفاده شوند؟
4. چه تفاوتی میان یک سرویس مشروع و سرویس مشکوک وجود دارد؟
5. چرا بررسی زمان ایجاد، مالک، مسیر اجرا و رفتار سرویس اهمیت دارد؟

### ۲۵. Linux Logging و احراز هویت
1. نقش Syslog و journald چیست؟
2. لاگ‌های Authentication معمولاً چه اطلاعاتی فراهم می‌کنند؟
3. چرا نبود لاگ ورود ناموفق لزوماً به معنی نبود تلاش برای ورود نیست؟
4. تفاوت Authentication و Privilege Escalation در لینوکس چیست؟
5. در بررسی یک حساب مشکوک، چه ارتباطی میان هویت، نشست، Process و زمان فعالیت برقرار می‌کنی؟

### ۲۶. شبکه و امنیت در Linux
1. تفاوت Socket، Port و Service چیست؟
2. نقش SSH در مدیریت راه دور چیست؟
3. چه ریسک‌هایی در استفاده از SSH با تنظیمات ضعیف وجود دارد؟
4. تفاوت Host Firewall و Network Firewall چیست؟
5. چگونه ارتباطات خروجی غیرمعمول یک سرور لینوکسی را از فعالیت عادی سرویس تفکیک می‌کنی؟

---

# بخش پنجم — Offensive Security PEN-200 (PWK)، Basic Red Team و NBRT
## مبانی حمله، زنجیره نفوذ و درک دید مهاجم

> تمرکز این بخش بر فهم رفتار مهاجم و پیامدهای دفاعی آن است، نه اجرای تکنیک‌های نفوذ.

### ۲۷. مراحل کلی ارزیابی امنیت و نفوذ
1. تفاوت Vulnerability Assessment و Penetration Testing چیست؟
2. مراحل کلی یک Penetration Test از Scoping تا Reporting چیست؟
3. تفاوت Passive Reconnaissance و Active Reconnaissance چیست؟
4. چرا Scope و Rules of Engagement در فعالیت Red Team اهمیت حیاتی دارند؟
5. تفاوت اثبات وجود آسیب‌پذیری با اثبات اثر واقعی آن چیست؟

### ۲۸. Reconnaissance و Enumeration
1. هدف Reconnaissance در زنجیره حمله چیست؟
2. تفاوت Asset Discovery، Service Enumeration و Vulnerability Identification چیست؟
3. چرا اطلاعات عمومی سازمان می‌تواند سطح حمله را افزایش دهد؟
4. چگونه فعالیت شناسایی مجاز را از Reconnaissance غیرمجاز تفکیک می‌کنی؟
5. از دید SOC، چه الگوهایی می‌توانند نشانه فعالیت Discovery باشند؟

### ۲۹. Initial Access و Exploitation
1. مفهوم Initial Access در زنجیره حمله چیست؟
2. تفاوت Exploit، Payload و Vulnerability چیست؟
3. چرا وجود یک Exploit در ترافیک یا لاگ الزاماً به معنی موفقیت نفوذ نیست؟
4. چه شواهدی برای تفکیک تلاش ناموفق از Exploitation موفق اهمیت دارند؟
5. چگونه یک تحلیلگر SOC باید میزان اطمینان خود را در گزارش Exploitation بیان کند؟

### ۳۰. Privilege Escalation و Lateral Movement
1. تفاوت Vertical و Horizontal Privilege Escalation چیست؟
2. چرا مهاجم پس از Initial Access ممکن است به دنبال دسترسی بالاتر باشد؟
3. مفهوم Lateral Movement چیست؟
4. چه رابطه‌ای میان Credential Access، Privilege Escalation و Lateral Movement وجود دارد؟
5. چگونه می‌توان یک زنجیره احتمالی حرکت مهاجم را از چند Event مستقل بازسازی کرد؟

### ۳۱. Persistence، Defense Evasion و C2
1. تفاوت Persistence و Defense Evasion چیست؟
2. چرا مهاجم ممکن است از چند روش Persistence به‌صورت هم‌زمان استفاده کند؟
3. مفهوم Command and Control چیست؟
4. چگونه مهاجم می‌تواند ارتباط C2 را در ترافیک عادی پنهان کند؟
5. از دید SOC، چرا تحلیل رفتار و ارتباطات مهم‌تر از اتکا به یک IOC منفرد است؟

### ۳۲. Red Team در برابر Blue Team
1. تفاوت Red Team، Blue Team و Purple Team چیست؟
2. هدف اصلی Red Team Assessment چیست؟
3. تفاوت Penetration Test و Red Team Exercise چیست؟
4. چرا موفقیت Red Team الزاماً به معنی شکست کامل همه کنترل‌های امنیتی نیست؟
5. چگونه خروجی Red Team می‌تواند به بهبود Detection و Incident Response کمک کند؟

---

# بخش ششم — Penetration Testing and Ethical Hacking و SANS SEC560
## ارزیابی امنیت سازمانی و تحلیل زنجیره حمله

### ۳۳. Attack Surface و Exposure
1. Attack Surface چیست؟
2. تفاوت Attack Surface داخلی و خارجی چیست؟
3. چرا سرویس‌های فراموش‌شده یا Assetهای ناشناخته ریسک ایجاد می‌کنند؟
4. چگونه Exposure یک سرویس با احتمال Exploitation آن ارتباط پیدا می‌کند؟
5. چه اطلاعاتی باید برای اولویت‌بندی ریسک یک Asset در اختیار SOC باشد؟

### ۳۴. آسیب‌پذیری‌های سرویس‌ها و Misconfiguration
1. تفاوت آسیب‌پذیری نرم‌افزاری با پیکربندی ناامن چیست؟
2. چرا Default Credentials و سرویس‌های غیرضروری خطرناک هستند؟
3. مفهوم Attack Path چیست؟
4. چگونه چند ضعف کم‌اهمیت می‌توانند در کنار یکدیگر به ریسک جدی تبدیل شوند؟
5. چرا اصلاح یک آسیب‌پذیری بدون بررسی مسیرهای جایگزین دسترسی کافی نیست؟

### ۳۵. Enterprise Attack Path
1. مفهوم Attack Path در محیط سازمانی چیست؟
2. چرا ارتباط میان هویت، Endpoint، سرور و سرویس‌های حیاتی در تحلیل حمله اهمیت دارد؟
3. تفاوت دسترسی اولیه با دسترسی به Crown Jewels سازمان چیست؟
4. چگونه می‌توان نقاط کنترل و فرصت‌های Detection را در طول یک Attack Path شناسایی کرد؟
5. اگر مهاجم به هدف نهایی نرسیده باشد، آیا رخداد همچنان می‌تواند Severity بالا داشته باشد؟ چرا؟

### ۳۶. گزارش‌دهی و اعتبارسنجی یافته‌های امنیتی
1. تفاوت Finding، Evidence و Conclusion چیست؟
2. چرا هر یافته باید دارای شواهد قابل بازبینی باشد؟
3. مفهوم False Assurance در گزارش امنیتی چیست؟
4. چگونه محدودیت‌های ارزیابی را به‌صورت شفاف گزارش می‌کنی؟
5. چه تفاوتی میان گزارش فنی برای تیم امنیت و گزارش مدیریتی وجود دارد؟

---

# بخش هفتم — SANS SEC503
## Intrusion Detection، تحلیل ترافیک و تشخیص نفوذ

### ۳۷. اصول Intrusion Detection
1. تفاوت IDS و IPS چیست؟
2. تفاوت Signature-Based Detection و Anomaly-Based Detection چیست؟
3. مزایا و محدودیت‌های هر رویکرد چیست؟
4. چرا هیچ Detection Engineای پوشش کامل تهدیدها را تضمین نمی‌کند؟
5. مفهوم Detection Evasion چیست؟

### ۳۸. تحلیل Packet و Session
1. تفاوت Packet Analysis و Flow Analysis چیست؟
2. چه اطلاعاتی از Headerهای شبکه قابل استخراج است؟
3. چرا Session Context در تحلیل یک ارتباط مشکوک اهمیت دارد؟
4. محدودیت تحلیل ترافیک رمزنگاری‌شده چیست؟
5. چگونه Metadata شبکه می‌تواند بدون مشاهده محتوای ارتباط، شواهد ارزشمندی فراهم کند؟

### ۳۹. Network-Based Indicators
1. تفاوت IOC و IOA چیست؟
2. چه تفاوتی میان IP، Domain، URL، Certificate و Network Behavior به‌عنوان Indicator وجود دارد؟
3. چرا یک IP مشکوک به‌تنهایی اثبات‌کننده نفوذ نیست؟
4. مفهوم Reputation و Context در ارزیابی Indicator چیست؟
5. چگونه از وابستگی بیش از حد به IOCهای ثابت جلوگیری می‌کنی؟

### ۴۰. تحلیل الگوهای ترافیکی مخرب
1. چه ویژگی‌هایی می‌توانند نشانه Port Scanning باشند؟
2. چه تفاوتی میان Beaconing و ارتباط عادی دوره‌ای وجود دارد؟
3. DNS Tunneling چه ویژگی‌هایی در الگوی Queryها ایجاد می‌کند؟
4. چگونه Data Exfiltration می‌تواند در ترافیک مجاز یا رمزنگاری‌شده پنهان شود؟
5. چرا Baseline رفتاری شبکه در تشخیص این الگوها اهمیت دارد؟

### ۴۱. Network Detection و محدودیت‌های Visibility
1. تفاوت SPAN، TAP و Network Flow Monitoring در سطح مفهومی چیست؟
2. چرا محل استقرار Sensor بر کیفیت Detection اثر دارد؟
3. مفهوم Asymmetric Routing چه اثری بر مشاهده جریان شبکه دارد؟
4. چگونه Packet Loss یا محدودیت ظرفیت Sensor می‌تواند نتیجه تحلیل را تحت تأثیر قرار دهد؟
5. چرا تحلیلگر باید قبل از نتیجه‌گیری، کیفیت و کامل بودن Telemetry را ارزیابی کند؟

---

# بخش هشتم — SANS SEC504
## Incident Response و مدیریت رخداد

### ۴۲. Incident Handling Process
1. مراحل اصلی Incident Handling چیست؟
2. تفاوت Preparation، Identification، Containment، Eradication، Recovery و Lessons Learned چیست؟
3. چرا Preparation باید پیش از وقوع Incident انجام شده باشد؟
4. چه عواملی ترتیب و سرعت اجرای مراحل را تغییر می‌دهند؟
5. چرا Lessons Learned باید به تغییرات واقعی در کنترل‌ها و فرایندها منجر شود؟

### ۴۳. Triage و اعتبارسنجی رخداد
1. هدف اصلی Incident Triage چیست؟
2. تفاوت Alert Validation و Incident Scoping چیست؟
3. چگونه Severity و Confidence را از یکدیگر تفکیک می‌کنی؟
4. چرا یک رخداد با Confidence پایین ممکن است همچنان نیازمند رسیدگی فوری باشد؟
5. چه اطلاعاتی باید پیش از Escalation جمع‌آوری شود؟

### ۴۴. Evidence Handling و Forensic Readiness
1. مفهوم Forensic Readiness چیست؟
2. چرا زمان سیستم و Time Synchronization در تحقیقات اهمیت دارد؟
3. تفاوت Live Response و Offline Forensics چیست؟
4. چه زمانی جمع‌آوری شواهد فرّار اهمیت ویژه‌ای دارد؟
5. چگونه از Integrity شواهد در طول فرایند بررسی محافظت می‌کنی؟

### ۴۵. Ransomware Incident
1. تفاوت Ransomware، Data Extortion و Double Extortion چیست؟
2. چرا مشاهده فایل‌های رمزگذاری‌شده تنها یکی از نشانه‌های احتمالی رخداد است؟
3. چه فعالیت‌هایی ممکن است پیش از اجرای Ransomware رخ داده باشند؟
4. در یک رخداد با احتمال Ransomware، چه اولویت‌هایی برای Scope، Containment و حفظ شواهد داری؟
5. چرا بازگردانی Backup بدون اطمینان از حذف Persistence و دسترسی مهاجم می‌تواند خطرناک باشد؟

### ۴۶. ارتباطات و هماهنگی در Incident Response
1. چرا Incident Response صرفاً یک فعالیت فنی نیست؟
2. نقش SOC، تیم زیرساخت، تیم شبکه، مدیریت، حقوقی و کسب‌وکار در رخداد چیست؟
3. چه تفاوتی میان Technical Update و Executive Briefing وجود دارد؟
4. چگونه عدم قطعیت را بدون کم‌اهمیت جلوه دادن خطر گزارش می‌کنی؟
5. چه اطلاعاتی باید در Timeline و Incident Record ثبت شوند؟

---

# بخش نهم — SANS SEC511
## Continuous Monitoring و Security Operations

### ۴۷. Continuous Monitoring
1. Continuous Monitoring چیست و چه تفاوتی با بررسی دوره‌ای امنیت دارد؟
2. چرا Continuous Monitoring صرفاً به معنی جمع‌آوری مداوم لاگ نیست؟
3. چه رابطه‌ای میان Asset Inventory، Telemetry و Detection Coverage وجود دارد؟
4. چگونه می‌توان اثربخشی Continuous Monitoring را سنجید؟
5. چه محدودیت‌هایی در پایش مداوم محیط‌های بزرگ وجود دارد؟

### ۴۸. Security Visibility و Coverage
1. مفهوم Visibility در عملیات امنیتی چیست؟
2. تفاوت Visibility، Detection و Response چیست؟
3. چرا وجود EDR یا SIEM به‌تنهایی تضمین‌کننده Visibility کامل نیست؟
4. چگونه می‌توان شکاف‌های Logging و Monitoring را شناسایی کرد؟
5. اگر یک سیستم حیاتی Telemetry کافی نداشته باشد، چگونه ریسک آن را گزارش می‌کنی؟

### ۴۹. Security Operations و Use Case
1. Security Use Case چیست؟
2. چه تفاوتی میان Use Case، Detection Rule و Alert وجود دارد؟
3. یک Use Case مناسب چه ویژگی‌هایی دارد؟
4. چرا Use Case باید با تهدیدهای مرتبط با سازمان و منابع داده موجود تطبیق داشته باشد؟
5. چگونه می‌توان یک Use Case کم‌اثر را بازبینی یا بازنشسته کرد؟

### ۵۰. Metrics و بهبود عملیات SOC
1. تفاوت MTTD، MTTR و Dwell Time چیست؟
2. چرا تعداد Alertهای بسته‌شده معیار کافی برای سنجش عملکرد SOC نیست؟
3. چه شاخص‌هایی می‌توانند کیفیت Detection و Incident Response را نشان دهند؟
4. چگونه می‌توان اثر False Positiveهای زیاد را بر عملکرد SOC ارزیابی کرد؟
5. چرا KPI بدون تعریف دقیق و Context می‌تواند گمراه‌کننده باشد؟

---

# بخش دهم — SANS SEC555
## SIEM، Tactical Analytics و تحلیل امنیتی

### ۵۱. SIEM Architecture و Data Lifecycle
1. SIEM چه مسئله‌ای را در عملیات امنیتی حل می‌کند؟
2. چرخه داده از Log Source تا Search، Analytics و Alert چگونه است؟
3. تفاوت Log Collection، Parsing، Normalization، Enrichment و Correlation چیست؟
4. چرا Data Quality برای اعتبار Detection حیاتی است؟
5. چه ریسک‌هایی در طراحی نامناسب معماری SIEM وجود دارد؟

### ۵۲. Splunk Architecture و اجزای اصلی
1. نقش Forwarder، Indexer و Search Head در معماری Splunk چیست؟
2. تفاوت Universal Forwarder و Heavy Forwarder چیست؟
3. Index و Sourcetype چه مفاهیمی دارند؟
4. تفاوت Search-time و Index-time Processing در سطح مفهومی چیست؟
5. چرا طراحی مقیاس‌پذیر و کنترل دسترسی در معماری Splunk اهمیت دارد؟

### ۵۳. CIM، Data Model و Normalization
1. Common Information Model یا CIM چیست؟
2. CIM چگونه به استانداردسازی داده‌ها کمک می‌کند؟
3. Data Model چه مفهومی دارد و چه ارتباطی با CIM برقرار می‌کند؟
4. چرا Field Naming و Field Consistency در Correlation اهمیت دارند؟
5. اگر دو منبع داده یک مفهوم را با ساختارهای متفاوت ثبت کنند، چه مشکلاتی در تحلیل چندمنبعی ایجاد می‌شود؟

### ۵۴. Correlation و Contextual Analytics
1. Event Correlation چیست؟
2. تفاوت Correlation مبتنی بر زمان، هویت، میزبان و رفتار چیست؟
3. چرا Correlation چندمرحله‌ای می‌تواند از تحلیل یک Event منفرد ارزشمندتر باشد؟
4. مفهوم Entity Context چه نقشی در تحلیل دارد؟
5. چه عواملی باعث Correlation اشتباه یا ایجاد Alertهای تکراری می‌شوند؟

### ۵۵. Detection Logic و Tactical Analytics
1. تفاوت Rule-Based Detection و Behavioral Analytics چیست؟
2. Threshold-Based Detection چه مزایا و محدودیت‌هایی دارد؟
3. مفهوم Baseline در تحلیل رفتاری چیست؟
4. چرا Detection باید با شناخت رفتار عادی سازمان طراحی شود؟
5. چگونه می‌توان Detection را از نظر Precision، Recall و Operational Value ارزیابی کرد؟

### ۵۶. Alert Fatigue و Detection Tuning
1. Alert Fatigue چیست و چگونه بر عملکرد SOC اثر می‌گذارد؟
2. تفاوت Tuning یک Detection با Suppression کامل آن چیست؟
3. چه خطراتی در Allowlisting گسترده وجود دارد؟
4. چگونه می‌توان False Positive را کاهش داد بدون اینکه پوشش تهدید کاهش یابد؟
5. چرا هر تغییر در Detection باید مستند و قابل بازبینی باشد؟

---

# بخش یازدهم — SANS SEC542
## امنیت برنامه‌های وب و تحلیل حملات Web Application

### ۵۷. معماری Web Application
1. تفاوت Client-Side و Server-Side چیست؟
2. نقش Browser، Web Server، Application Server و Database چیست؟
3. تفاوت Authentication و Session Management در برنامه وب چیست؟
4. چرا اعتماد بیش از حد به ورودی سمت کاربر خطرناک است؟
5. چگونه ضعف در یکی از لایه‌های برنامه می‌تواند بر سایر لایه‌ها اثر بگذارد؟

### ۵۸. Injection و حملات ورودی
1. مفهوم Injection چیست؟
2. تفاوت SQL Injection، OS Command Injection و LDAP Injection چیست؟
3. چرا Parameterized Queries در کاهش ریسک SQL Injection مؤثر هستند؟
4. تفاوت Blind SQL Injection و Error-Based SQL Injection چیست؟
5. از دید SOC، چه شواهدی می‌توانند نشانه تلاش برای Injection باشند؟

### ۵۹. XSS و CSRF
1. تفاوت Reflected، Stored و DOM-Based XSS چیست؟
2. چرا XSS می‌تواند بر Session و اعتماد کاربر اثر بگذارد؟
3. CSRF چگونه از نشست احراز هویت‌شده قربانی سوءاستفاده می‌کند؟
4. تفاوت دفاع‌های اصلی در برابر XSS و CSRF چیست؟
5. چرا مشاهده یک Payload مشکوک در Request الزاماً اثبات‌کننده Exploitation موفق نیست؟

### ۶۰. XXE، SSRF و حملات سمت سرور
1. XXE چیست و چرا پردازش ناامن XML می‌تواند خطرناک باشد؟
2. SSRF چگونه باعث می‌شود سرور به مقصدی ناخواسته درخواست ارسال کند؟
3. چرا دسترسی به Metadata Service در محیط‌های Cloud می‌تواند حساس باشد؟
4. تفاوت SSRF با Open Redirect چیست؟
5. چه شواهدی در Web، Proxy و Network Logs می‌تواند به بررسی این حملات کمک کند؟

### ۶۱. Session، Access Control و Web Security
1. Broken Access Control چه مفهومی دارد؟
2. تفاوت Authentication Bypass و Authorization Bypass چیست؟
3. IDOR چگونه می‌تواند باعث دسترسی غیرمجاز به اطلاعات شود؟
4. چرا Session Token باید به‌درستی محافظت و مدیریت شود؟
5. چگونه رفتار عادی کاربر را از سوءاستفاده از دسترسی در برنامه وب تفکیک می‌کنی؟

### ۶۲. Web Logs و تشخیص حملات
1. Access Log و Error Log چه تفاوتی دارند؟
2. چرا HTTP Status Code به‌تنهایی برای تشخیص حمله کافی نیست؟
3. چه اطلاعاتی از Request، URI، User-Agent، Source IP و Response Size ارزش تحلیلی دارند؟
4. چگونه می‌توان تلاش برای Enumeration یا Automated Scanning را تشخیص داد؟
5. چرا Correlation میان Web Server، Application، WAF و Identity Logs اهمیت دارد؟

---

# بخش دوازدهم — SANS FOR500
## Windows Forensics

### ۶۳. اصول Windows Forensics
1. تفاوت Incident Response و Digital Forensics چیست؟
2. تفاوت Artifact و Evidence چیست؟
3. چرا شناخت ساختار داخلی ویندوز برای تفسیر Artifactها ضروری است؟
4. مفهوم Timeline Analysis چیست؟
5. چرا یک Artifact منفرد معمولاً برای نتیجه‌گیری قطعی کافی نیست؟

### ۶۴. Windows Registry
1. Registry چه نقشی در Windows دارد؟
2. Hive و Key چه مفاهیمی دارند؟
3. چرا Registry می‌تواند شواهدی از فعالیت کاربر یا Persistence فراهم کند؟
4. تفاوت Last Write Time با زمان واقعی وقوع یک فعالیت چیست؟
5. چه محدودیت‌هایی در تفسیر زمان‌ها و داده‌های Registry وجود دارد؟

### ۶۵. User Activity Artifacts
1. RecentDocs چه نوع اطلاعاتی فراهم می‌کند؟
2. مفهوم LNK Files چیست و چگونه می‌تواند در بازسازی فعالیت کاربر کمک کند؟
3. Jump Lists چه اطلاعاتی درباره استفاده از برنامه‌ها فراهم می‌کنند؟
4. Prefetch چه نوع شواهدی درباره اجرای برنامه‌ها می‌تواند ارائه دهد؟
5. چرا نبود یک Artifact لزوماً به معنی اجرا نشدن برنامه نیست؟

### ۶۶. Execution و Persistence Artifacts
1. تفاوت Prefetch، Amcache و Shimcache در سطح شواهد چیست؟
2. چرا این Artifactها نباید بدون در نظر گرفتن محدودیت‌هایشان تفسیر شوند؟
3. Scheduled Tasks چه شواهدی در تحقیقات Forensic فراهم می‌کنند؟
4. چه تفاوتی میان شواهد ایجاد یک سازوکار Persistence و اثبات اجرای موفق آن وجود دارد؟
5. چگونه چند Artifact مستقل می‌توانند یک فرضیه اجرایی را تقویت کنند؟

### ۶۷. Timeline و Correlation در Forensics
1. چرا Timeline Reconstruction در بررسی Incident اهمیت دارد؟
2. تفاوت زمان ایجاد، تغییر، دسترسی و اجرای یک فایل چیست؟
3. Time Zone و Clock Drift چگونه می‌توانند Timeline را دچار خطا کنند؟
4. چگونه شواهد سیستم، کاربر و شبکه را در یک Timeline مشترک قرار می‌دهی؟
5. چگونه Conflicting Evidence را مدیریت و گزارش می‌کنی؟

---

# بخش سیزدهم — SANS FOR508
## Advanced Incident Response، Threat Hunting و تحلیل پیشرفته

### ۶۸. Advanced Incident Response
1. چه تفاوتی میان Incident ساده و رخداد پیچیده سازمانی وجود دارد؟
2. چرا تعیین Scope در رخدادهای پیشرفته دشوارتر است؟
3. چگونه می‌توان از شواهد ناقص برای ساخت فرضیه‌های قابل آزمون استفاده کرد؟
4. تفاوت Confirmed، Likely و Possible در گزارش تحلیلی چیست؟
5. چگونه از نتیجه‌گیری زودهنگام در تحقیقات پیچیده جلوگیری می‌کنی؟

### ۶۹. Memory Forensics
1. چرا Memory Forensics در برخی رخدادها ارزشمندتر از بررسی صرف دیسک است؟
2. چه نوع شواهدی ممکن است فقط در حافظه فرّار قابل مشاهده باشند؟
3. تفاوت Process، Thread، Handle و Module در تحلیل حافظه چیست؟
4. چرا وجود یک Process مشکوک در Memory باید با سایر شواهد تطبیق داده شود؟
5. چه محدودیت‌هایی در جمع‌آوری و تحلیل Memory وجود دارد؟

### ۷۰. Advanced Threat Hunting
1. تفاوت IOC Hunting و Behavior-Based Hunting چیست؟
2. چگونه فرضیه Hunting را از یک رفتار غیرعادی استخراج می‌کنی؟
3. چرا شناخت رفتار عادی محیط برای Hunting پیشرفته ضروری است؟
4. چگونه می‌توان فرضیه‌ای را که شواهد اولیه آن را تأیید نمی‌کنند اصلاح یا رد کرد؟
5. چه زمانی یک فعالیت Hunting باید به Incident Investigation تبدیل شود؟

### ۷۱. Credential Theft و حرکت مهاجم
1. چرا Credentialها یکی از اهداف اصلی مهاجمان هستند؟
2. تفاوت Credential Dumping، Pass-the-Hash و Pass-the-Ticket در سطح مفهومی چیست؟
3. Kerberos Ticket Abuse چه تهدیدهایی برای محیط Active Directory ایجاد می‌کند؟
4. چگونه می‌توان شواهد مرتبط با Credential Access را با Logon و Lateral Movement مرتبط کرد؟
5. چرا Reset کردن Password به‌تنهایی همیشه برای رفع کامل خطر کافی نیست؟

### ۷۲. Advanced Persistence و Defense Evasion
1. چرا مهاجم ممکن است چندین سازوکار Persistence ایجاد کند؟
2. تفاوت Hiding، Obfuscation و Masquerading چیست؟
3. چگونه مهاجم می‌تواند از ابزارهای قانونی سیستم برای فعالیت مخرب استفاده کند؟
4. چرا تشخیص رفتار مبتنی بر Context در برابر ابزارهای Dual-Use اهمیت دارد؟
5. چگونه می‌توان اطمینان یافت که پس از Eradication، مسیر دسترسی جایگزین باقی نمانده است؟

### ۷۳. Threat Intelligence و تحلیل Campaign
1. تفاوت Tactical، Operational و Strategic Threat Intelligence چیست؟
2. تفاوت Threat Actor، Campaign، TTP و IOC چیست؟
3. چرا Attribution مهاجم باید با احتیاط انجام شود؟
4. چگونه اطلاعات Threat Intelligence را به Detectionهای قابل استفاده تبدیل می‌کنی؟
5. چرا Indicatorهای قدیمی یا بدون Context ممکن است باعث Detection اشتباه شوند؟

---

# بخش چهاردهم — سناریوهای تلفیقی سطح SOC T2
## ترکیب دانش چند دوره در موقعیت‌های واقعی سازمانی

### ۷۴. سناریوی حمله چندمرحله‌ای به Windows Endpoint
کاربری یک فایل Office را باز می‌کند. پس از آن یک فرایند Script Interpreter اجرا می‌شود، ارتباطی با مقصد خارجی شکل می‌گیرد و سپس فعالیت‌هایی مرتبط با جمع‌آوری اطلاعات مشاهده می‌شود.

1. چه فرضیه‌هایی درباره زنجیره حمله مطرح می‌کنی؟
2. چگونه Parent-Child Process Relationship را در کنار Network Context تفسیر می‌کنی؟
3. چه شواهدی برای تفکیک فعالیت مجاز از رفتار مخرب نیاز داری؟
4. چگونه Scope رخداد را مشخص می‌کنی؟
5. اگر Exfiltration هنوز اثبات نشده باشد، نتیجه را چگونه گزارش می‌کنی؟

### ۷۵. سناریوی احتمال Account Compromise در Active Directory
یک حساب کاربری در زمان غیرمعمول از یک سیستم ناشناخته احراز هویت می‌شود. سپس همان حساب به چند سرور حساس دسترسی پیدا می‌کند.

1. چه فرضیه‌هایی مطرح می‌کنی؟
2. چگونه رفتار عادی کاربر و الگوی دسترسی معمول او را در تحلیل لحاظ می‌کنی؟
3. چه تفاوتی میان Account Compromise و استفاده مجاز اما غیرمعمول وجود دارد؟
4. چگونه احتمال Privilege Escalation و Lateral Movement را بررسی می‌کنی؟
5. چه اقدامات اولیه‌ای برای حفاظت از هویت و محدودسازی رخداد در نظر می‌گیری؟

### ۷۶. سناریوی DNS و احتمال Data Exfiltration
یک Endpoint تعداد زیادی DNS Query با نام‌های طولانی به دامنه‌ای ناشناخته ارسال می‌کند. در همان بازه، حجم ارتباط خروجی سیستم نیز افزایش یافته است.

1. چه فرضیه‌هایی مطرح می‌کنی؟
2. چه تفاوتی میان DNS Tunneling، نرم‌افزارهای مجاز و رفتارهای عادی DNS وجود دارد؟
3. چگونه شواهد DNS، Proxy و Endpoint را با یکدیگر Correlate می‌کنی؟
4. چه شواهدی برای اثبات یا رد Exfiltration لازم است؟
5. چه زمانی باید رخداد را Escalate کنی؟

### ۷۷. سناریوی Web Application و دسترسی غیرمجاز
WAF چند Request مشکوک به SQL Injection را ثبت می‌کند. در همان بازه، Application Logs خطاهای غیرمعمول و Database Logs افزایش Queryهای غیرعادی را نشان می‌دهند.

1. چرا Alert مربوط به WAF به‌تنهایی برای اثبات Exploitation کافی نیست؟
2. چگونه Request، Response، Application و Database Context را کنار هم قرار می‌دهی؟
3. چه تفاوتی میان تلاش ناموفق و دسترسی موفق به داده وجود دارد؟
4. چگونه Impact احتمالی بر Confidentiality و Integrity را ارزیابی می‌کنی؟
5. چه اطلاعاتی باید در گزارش Incident ثبت شوند؟

### ۷۸. سناریوی Linux Server Compromise
روی یک سرور لینوکسی، یک حساب سرویس در زمان غیرمعمول فعالیت می‌کند. سپس Process جدیدی اجرا شده و ارتباط خروجی ناشناخته‌ای برقرار می‌شود. یک Job زمان‌بندی‌شده نیز اخیراً تغییر کرده است.

1. چه فرضیه‌هایی درباره Initial Access و Persistence مطرح می‌کنی؟
2. چگونه ارتباط میان User، Process، Service و Scheduled Job را تحلیل می‌کنی؟
3. چه شواهدی برای تشخیص Privilege Escalation نیاز داری؟
4. چگونه Scope رخداد را در محیط Linux مشخص می‌کنی؟
5. چه ملاحظاتی برای Containment سروری که سرویس حیاتی ارائه می‌دهد داری؟

### ۷۹. سناریوی نقص Visibility در SIEM
تیم SOC متوجه می‌شود بخشی از Endpointها داده‌های EDR ارسال نمی‌کنند و برخی Log Sourceها نیز با تأخیر در Splunk ظاهر می‌شوند. در همین زمان یک رخداد امنیتی احتمالی در شبکه گزارش شده است.

1. چرا نبود Alert را نمی‌توان معادل نبود تهدید دانست؟
2. چه تفاوتی میان Detection Gap و Incident وجود دارد؟
3. چگونه اثر Data Delay و Missing Telemetry را بر اعتبار Timeline ارزیابی می‌کنی؟
4. چگونه باید محدودیت Visibility را به مدیر SOC گزارش کنی؟
5. چه اقداماتی برای بازیابی پوشش مانیتورینگ و کاهش ریسک پیشنهاد می‌کنی؟

### ۸۰. سناریوی Incident پیچیده با چند منبع داده
EDR، Windows Logs، Firewall، Proxy و Active Directory هرکدام رویدادهایی با شدت متوسط ثبت کرده‌اند. کنار هم قرار گرفتن آن‌ها احتمال نفوذ فعال را مطرح می‌کند. یکی از سیستم‌های مشکوک میزبان سرویس حیاتی سازمان است و شواهد هنوز کامل نیستند.

1. چگونه تشخیص می‌دهی رویدادها بخشی از یک Incident واحد هستند؟
2. چگونه Confidence، Severity، Priority و Impact را از یکدیگر تفکیک می‌کنی؟
3. چگونه Scope و Timeline احتمالی حمله را می‌سازی؟
4. چگونه درباره Containment با در نظر گرفتن ریسک عملیاتی تصمیم می‌گیری؟
5. چه زمانی و با چه شواهدی رخداد را Escalate می‌کنی؟
6. پس از مهار، چه اقداماتی برای Eradication، Recovery و Lessons Learned پیشنهاد می‌کنی؟
7. چه تغییراتی در Data Quality، Correlation و Detectionهای Splunk می‌تواند احتمال تکرار چنین رخدادی را کاهش دهد؟

---

# چارچوب پیشنهادی ارزیابی پاسخ‌ها

هر پاسخ را می‌توان از ۱۰۰ امتیاز ارزیابی کرد:

| معیار | امتیاز |
|---|---:|
| درستی مفاهیم و دقت اصطلاحات | ۲۵ |
| عمق دانش و ارتباط میان مفاهیم | ۲۵ |
| تحلیل شواهد و تفکیک فرضیه از واقعیت | ۲۰ |
| تصمیم‌گیری، اولویت‌بندی و مدیریت ریسک | ۲۰ |
| ساختار و کیفیت ارائه پاسخ | ۱۰ |
| **مجموع** | **۱۰۰** |

## سطوح پیشنهادی تفسیر نتیجه

- **۹۰ تا ۱۰۰:** تسلط مفهومی قوی و توانایی تحلیل در سطح پیشرفته
- **۸۰ تا ۸۹:** آمادگی خوب برای مسئولیت‌های SOC T2
- **۷۰ تا ۷۹:** پایه قابل قبول، همراه با شکاف‌های دانشی مشخص
- **۶۰ تا ۶۹:** نیازمند تقویت مفاهیم و تحلیل سناریو
- **کمتر از ۶۰:** نیازمند مرور ساختاریافته مباحث پایه

این بازه‌ها معیار پیشنهادی همین بانک سؤال هستند و استاندارد رسمی استخدام محسوب نمی‌شوند.

## راهنمای استفاده از بانک سؤال

1. ابتدا به هر سؤال بدون مراجعه به منابع پاسخ بده.
2. پاسخ را با مثال مفهومی و استدلال ارائه کن؛ از حفظ کردن تعریف‌ها خودداری کن.
3. هرجا شواهد کافی نیست، صریحاً عدم قطعیت را بیان کن.
4. در سناریوها، میان مشاهده، فرضیه، نتیجه‌گیری و اقدام پیشنهادی تفاوت قائل شو.
5. برای سؤالات Splunk، معماری، منطق Detection، Correlation، Data Quality، CIM و Data Model را توضیح بده؛ نوشتن SPL هدف این مجموعه نیست.
6. سؤالات تلفیقی پایانی را پس از مرور بخش‌های تخصصی پاسخ بده.

**پایان بانک سؤالات — ۸۰ سؤال Concept-Based برای مصاحبه SOC Analyst T2**