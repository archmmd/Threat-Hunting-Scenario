# جزوه کامل پوستر SANS «Hunt Evil» — نسخه مصاحبه SOC

**منبع:** پوستر SANS DFIR (FOR508 v4.11، ۲۰۲۴) شامل دو صفحه: ۱) *Find Evil – Know Normal* (پروسس‌های عادی ویندوز) و ۲) *Hunt Evil: Lateral Movement* (حرکت جانبی و شواهد اجرای برنامه).
**راهنمای علامت‌ها:** هرچه بدون علامت است مستقیماً از پوستر آمده. بخش‌هایی با برچسب **[افزوده]** دانش تکمیلی من برای کاربرد در مصاحبه است و روی پوستر نیست.

---

# فهرست
1. ذهنیت Hunt Evil و چارچوب ۶ سؤال
2. صفحه ۱: Know Normal، رفرنس پروسس‌ها
3. صفحه ۲: Lateral Movement (Remote Access و Remote Execution)
4. Evidence of Program Execution (۷ آرتیفکت)
5. جدول Event IDهای حیاتی
6. سناریوهای شکار و ساخت Timeline
7. ۳۰ سؤال و جواب مصاحبه‌ای
8. کارت‌های حفظی و دام‌های مصاحبه

---

# ۱. ذهنیت Hunt Evil

**جمله اصلی پوستر:** «Find Evil – Know Normal». اگر وضعیت عادی ویندوز را بدانید، فقط **Outlierها** را بررسی می‌کنید و در نویز غرق نمی‌شوید.

**حرکت جانبی اجتناب‌ناپذیر است:** پوستر می‌گوید هر مهاجمی، حتی ماهر، برای رسیدن به هدف باید به‌صورت پنهانی از سیستمی به سیستم دیگر برود و از یکی از تکنیک‌های همین پوستر استفاده می‌کند. پس شکار Lateral Movement اغلب مؤثرترین راه Scoping و پیش‌بینی قدم بعدی مهاجم است.

## چارچوب ۶ سؤال برای هر پروسس **[افزوده — جمع‌بندی روش پوستر]**
برای هر پروسس مشکوک، این ۶ ویژگی را با Baseline مقایسه کنید (پوستر دقیقاً همین ۶ فیلد را برای هر پروسس می‌دهد):

| # | ویژگی | سؤال |
|---|---|---|
| ۱ | **Image Path** | از مسیر درست اجرا شده؟ |
| ۲ | **Parent Process** | والد درست است؟ (یا Orphan عادی است؟) |
| ۳ | **Number of Instances** | تعداد نمونه‌ها طبیعی است؟ |
| ۴ | **User Account** | با حساب مناسب اجرا شده؟ |
| ۵ | **Start Time** | زمان شروع منطقی است؟ (Boot یا بعد از Logon) |
| ۶ | **Command Line / رفتار** | آرگومان‌ها و رفتار با کارکرد این پروسس می‌خواند؟ |

**قاعده تصمیم:** انحراف در یک ویژگی = «مشکوک، باید ادامه بدهم». انحراف همزمان در چند ویژگی (مثلاً مسیر غلط + والد غلط + اتصال خارجی) = احتمال بسیار بالای Malware. هیچ‌کدام به‌تنهایی «اثبات» نیست؛ اثبات از شواهد مستقل (حافظه، هش/امضا، شبکه، لاگ) می‌آید.

---

# ۲. صفحه ۱: Know Normal — پروسس‌های ویندوز

## ۲.۱ جدول مرجع سریع (حفظی)

| پروسس | مسیر | والد | تعداد | کاربر | زمان شروع |
|---|---|---|---|---|---|
| **System** | N/A (از Image نیست) | None | ۱ | Local System | Boot |
| **smss.exe** | `%SystemRoot%\System32\smss.exe` | System | ۱ Master + ۱ Child به‌ازای هر Session (Child بعد از ساخت Session خارج می‌شود) | Local System | چند ثانیه بعد Boot (Master) |
| **csrss.exe** | `System32\csrss.exe` | Orphan (از smss که خارج شده) | ۲ یا بیشتر (یکی برای هر Session) | Local System | چند ثانیه بعد Boot (Session 0 و 1) |
| **wininit.exe** | `System32\wininit.exe` | Orphan (از smss) | ۱ | Local System | چند ثانیه بعد Boot |
| **services.exe** | `System32\services.exe` | wininit.exe | ۱ | Local System | چند ثانیه بعد Boot |
| **svchost.exe** | `System32\svchost.exe` | services.exe (اغلب) | زیاد (حداقل ۱۰ و غالباً بیش از ۵۰) | Local System / Network Service / Local Service (+ Per-user services) | نزدیک Boot ولی بعد از Boot هم |
| **lsaiso.exe** | `System32\lsaiso.exe` | wininit.exe | ۰ یا ۱ | Local System | چند ثانیه بعد Boot |
| **lsass.exe** | `System32\lsass.exe` | wininit.exe | ۱ | Local System | چند ثانیه بعد Boot |
| **winlogon.exe** | `System32\winlogon.exe` | Orphan (از smss) | ۱ یا بیشتر | Local System | Boot (Session 1)؛ بقیه با Sessionهای جدید |
| **explorer.exe** | `%SystemRoot%\explorer.exe` (**نه System32**) | Orphan (از userinit.exe) | ۱ یا بیشتر به‌ازای هر کاربر | کاربر Logon‌شده | شروع Logon تعاملی |
| **RuntimeBroker.exe** | `System32\RuntimeBroker.exe` | svchost.exe | ۱ یا بیشتر | معمولاً کاربر Logon‌شده | بسیار متغیر |
| **taskhostw.exe** | `System32\taskhostw.exe` | svchost.exe | ۱ یا بیشتر | کاربر و/یا حساب‌های سرویس محلی | متغیر |

> **«Orphan» یعنی چه؟** والد (smss.exe یا userinit.exe) بعد از ساخت پروسس خارج شده؛ پس در Process Tree والد دیده نمی‌شود. این **عادی است** و نباید Alert باشد.

## ۲.۲ درخت پروسس عادی (Windows 10، مطابق پوستر)
```
System Idle Process
└─ System
   ├─ smss.exe
   ├─ Memory Compression
   └─ Interrupts
Secure System
csrss.exe              (Orphan، ≥۲ نمونه)
wininit.exe            (Orphan)
└─ services.exe
│  └─ svchost.exe ×N  (RuntimeBroker, taskhostw, sihost, WmiPrvSE, MsMpEng,
│                      SearchIndexer, spoolsv, SecurityHealthService ...)
├─ lsaiso.exe          (فقط با VBS/Credential Guard)
└─ lsass.exe
winlogon.exe           (Orphan)
├─ fontdrvhost.exe
└─ dwm.exe
explorer.exe           (Orphan، از userinit)
└─ OneDrive.exe, MSASCuiL.exe, powershell.exe → conhost.exe ...
```

## ۲.۳ توضیح هر پروسس + چه چیزی «Evil» است

### System
- **کار:** بیشتر Threadهای Kernel-mode؛ ماژول‌های آن عمدتاً درایور (`.sys`) و `ntoskrnl.exe`.
- **Baseline:** ۱ نمونه، Parent ندارد، Local System، در Boot.
- **Evil [افزوده]:** هر نمونه دوم، یا پروسس با نام «System» که Image Path دارد و در مسیر عادی اجرا می‌شود.

### smss.exe (Session Manager)
- **کار:** ساخت Sessionها. Master یک Child برای هر Session می‌سازد؛ Child پس از راه‌اندازی `csrss.exe` و `wininit.exe` (Session 0) یا `winlogon.exe` (Session ≥1) **خارج می‌شود**.
- **Evil [افزوده]:** smss با والدی غیر از System، مسیر غیر System32، یا Childهای دائمی که خارج نمی‌شوند.

### csrss.exe
- **کار:** Windows subsystem در User-mode؛ مدیریت پروسس/Thread، بارگذاری بسیاری از DLLهای Windows API، کمک به Shutdown. به‌ازای هر Session یک نمونه (Session 0 = سرویس‌ها، Session 1 = کنسول محلی؛ RDP/Fast User Switching = Session جدید).
- **Evil [افزوده]:** ۱ نمونه یا کمتر روی سیستم عادی، مسیر غیر System32 (نمونه‌های نام‌شبیه مثل `csrs.exe`)، والد قابل‌مشاهده.

### wininit.exe
- **کار:** شروع پروسس‌های Session 0: **services.exe، lsass.exe، lsaiso.exe** (در حالت Credential Guard). تا قبل از Windows 10، `lsm.exe` را هم می‌ساخت؛ از Windows 10 به `lsm.dll` داخل svchost رفته.
- **Evil [افزوده]:** نمونه دوم یا اجرا از مسیر دیگر.

### services.exe
- **کار:** UBPM (Unified Background Process Manager) و **SCM** (Service Control Manager) برای بارگذاری سرویس‌ها و درایورهای Auto-start. بعد از اولین Logon موفق تعاملی، `LastKnownGood` را روی CurrentControlSet تنظیم می‌کند.
- **Baseline:** فقط یک نمونه، والد wininit.
- **Evil:** نمونه دوم؛ والد غیر wininit؛ اجرا از مسیر دیگر.

### svchost.exe (محبوب‌ترین پوشش مهاجم)
- **کار:** میزبان سرویس‌های DLL-based.
- **پارامترها:** `-k` گروه سرویس (DcomLaunch، RPCSS، LocalService، netsvcs، NetworkService، UnistackSvcGroup ...)، `-s` شناسه سرویس (LanmanServer، WinRM، Winmgmt)، `-p` اعمال Policy.
- **نکته:** از Windows 10 نسخه 1703، در سیستم‌های با بیش از 3.5GB RAM اکثر سرویس‌ها نمونه جدا دارند ← **بیش از ۵۰ نمونه عادی است**. در Windows 10+ سرویس‌های Per-user با Integrity متوسط هم وجود دارد.
- **سوءاستفاده (پوستر):** میزبانی DLL مخرب به‌عنوان سرویس، یا **پروسس با نام مشابه** برای Blend in.
- **Evil:** ❶ والد غیر services.exe ❷ بدون `-k` ❸ مسیر غیر System32 ❹ نام مشابه (`svch0st`, `scvhost`, `svchosts`) ❺ کاربر عجیب **[افزوده برای ❹ و ❺]**.

### lsaiso.exe
- **کار:** وقتی **VBS** فعال است (همراه Credential Guard)، ذخیره امن Credential از lsass به lsaiso می‌رود که با مجازی‌سازی سخت‌افزاری ایزوله است. lsass درخواست‌های احراز هویت راه‌دور را با RPC به آن پراکسی می‌کند.
- **Baseline:** صفر یا یک نمونه، والد wininit.
- **Evil:** **اگر VBS فعال نیست، lsaiso نباید اجرا شود.** پس وجود آن روی سیستم بدون VBS یعنی احتمال جعل (Masquerading).

### lsass.exe
- **کار:** احراز هویت با Authentication Package (`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`): **Kerberos** برای حساب‌های دامنه و **MSV1_0** برای محلی. اجرای Local Security Policy (Password/Audit Policy) و **نوشتن رویدادهای Security Log**.
- **Baseline:** فقط یک نمونه، والد wininit، **به‌ندرت Child دارد** (استثنا: EFS).
- **Evil:** نمونه دوم، والد غیر wininit، مسیر غلط، **Child دارد**، یا Handle/دسترسی مشکوک به lsass توسط پروسس دیگر (Credential Dumping) **[افزوده برای Handle/Dumping]**.

### winlogon.exe
- **کار:** Logon/Logoff تعاملی. `LogonUI.exe` را اجرا می‌کند؛ Credential به lsass می‌رود؛ بعد از احراز هویت `NTUSER.DAT` را در HKCU بارگذاری و Shell (معمولاً explorer.exe) را با `userinit.exe` اجرا می‌کند. Childهای عادی: `dwm.exe` و `fontdrvhost.exe`.
- **Baseline:** Orphan، Local System، نمونه اول در Boot؛ نمونه‌های بعدی با RDP یا Fast User Switching.

### explorer.exe
- **کار:** File browser + رابط کاربری (Desktop، Start، Taskbar). Shell پیش‌فرض در `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`.
- **نکته کلیدی پوستر:** explorer.exe **قانونی در `%SystemRoot%` است نه `System32`**. پس `System32\explorer.exe` یا هر مسیر دیگر مشکوک است.
- **نکته:** چند نمونه به‌ازای یک کاربر عادی است (گزینه «Launch folder windows in a separate process»). Shell را می‌توان به `cmd.exe` یا `powershell.exe` تغییر داد ← مقدار `Shell` در رجیستری هم Persistence است **[افزوده]**.

### RuntimeBroker.exe
- **کار:** واسطه بین اپ‌های UWP (محدود) و Windows API کامل. تقریباً یک نمونه به‌ازای هر اپ UWP (مثلاً اجرای Calculator ← RuntimeBroker).
- **Baseline:** والد svchost، کاربر Logon‌شده، زمان شروع متغیر.
- **Evil [افزوده]:** والد غیر svchost، مسیر غیر System32.

### taskhostw.exe
- **کار:** میزبان عمومی **Scheduled Taskهای ویندوز**؛ در یک Loop منتظر Trigger (زمان، Logon، Startup، CPU Idle، رویداد لاگ، Lock/Unlock) می‌ماند. بیش از ۲۰۰ Task پیش‌فرض در Windows 11 Enterprise (همه فعال نیستند). **همه فایل‌های اجرایی Taskهای پیش‌فرض Windows 10+ امضای Microsoft دارند.** جایگزین `taskhost.exe` و `taskhostex.exe` شده است.
- **Evil:** والد غیر svchost، مسیر غلط، یا Task که باینری امضا‌نشده/غیرمایکروسافتی اجرا می‌کند.

## ۲.۴ لیست سریع انحراف‌ها (ماتریس Evil) **[افزوده — جمع‌بندی از Baseline بالا]**

| انحراف | مثال | معنی |
|---|---|---|
| نام شبیه (Typosquatting) | `scvhost.exe`, `lsasss.exe`, `svch0st.exe` | Masquerading |
| مسیر غلط | `C:\Users\X\AppData\...\svchost.exe` | Masquerading/Dropper |
| والد غلط | `svchost` با والد `cmd.exe` یا `explorer.exe` | Process Injection یا اجرای دستی |
| تعداد غلط | دو lsass؛ یک csrss روی سیستم عادی | جعل |
| کاربر غلط | `svchost` با حساب کاربر عادی | Masquerading |
| زمان شروع غلط | `services.exe` یا `lsass.exe` ساعت‌ها بعد از Boot | Restart/Injection/جعل |
| Child غیرمنتظره | `lsass.exe` ← `cmd.exe` | Exploit/Injection |
| Orphan مشکوک | Orphan غیر از smss/userinit | والد خارج‌شده؛ بررسی بیشتر |
| lsaiso بدون VBS | lsaiso.exe روی سیستم بدون Credential Guard | جعل |

---

# ۳. صفحه ۲: Lateral Movement

## ۳.۱ مدل ذهنی: Source و Destination
هر تکنیک Lateral Movement دو سمت دارد:

- **Source (مبدأ):** سیستمی که مهاجم از آن شروع می‌کند. آرتیفکت‌ها: **ابزار اجراشده** (net.exe، mstsc.exe، psexec.exe ...) و **رد اتصال به مقصد**.
- **Destination (مقصد):** سیستم هدف. آرتیفکت‌ها: **Logon**، ساخت سرویس/Task/پروسس، فایل‌های کپی‌شده.

هر تکنیک سه دسته شاهد دارد: **Event Logs** (رویدادهای ویندوز)، **Registry** و **File System**.

> **اولین پاسخ هنگام Scoping:** «در Source به دنبال *چه ابزاری و به کدام مقصد*؛ در Destination به دنبال *چه کسی، از کدام IP، چه چیزی ساخت/اجرا کرد*.»

## ۳.۲ الگوی مشترک در Destination
تقریباً در همه تکنیک‌های Remote Execution:
- **4624 Logon Type 3** (Network) با Source IP و Logon User Name
- **4672** (Special Privileges) ← کاربر Administrative؛ **پیش‌نیاز دسترسی به Share پیش‌فرض مثل `C$` و `ADMIN$`**
- ردپای اجرا: Prefetch، ShimCache، Amcache برای ابزار/Payload

استثنا: RDP از **Type 10** استفاده می‌کند.

---

## ۳.۳ Remote Access

### ۱) Remote Desktop (RDP) — پورت 3389

**Source (سیستم مبدأ):**
| دسته | آرتیفکت |
|---|---|
| Event Log | `security.evtx`: **4648** (Logon با Credential جایگزین؛ اگر NLA در مقصد فعال باشد) با Current User، Alternate User، Destination Host/IP، Process Name |
| Event Log | `Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx`: **1024** (Destination Host Name)، **1102** (Destination IP) |
| Registry | `NTUSER\Software\Microsoft\Terminal Server Client\Servers` (مقاصد RDP به‌ازای هر کاربر) |
| Registry | ShimCache، BAM/DAM (آخرین اجرا)، Amcache (اولین اجرا)، **UserAssist** (آخرین اجرا و تعداد)، **RecentApps** (زیرکلید RecentItems: مقاصد و زمان‌ها) برای `mstsc.exe` |
| File System | Jump Lists (`{MSTSC-APPID}-automaticDestinations-ms`: مقصد و زمان)، Prefetch `mstsc.exe-{hash}.pf` |
| File System | **Bitmap Cache**: `C:\Users\<User>\AppData\Local\Microsoft\Terminal Server Client\Cache` (`bcache##.bmc`، `cache####.bin`) ← حتی **تصاویر صفحه‌ای** که دیده شده را می‌شود بازسازی کرد |
| File System | `Default.rdp` در `Documents` |

**Destination:**
| دسته | آرتیفکت |
|---|---|
| Security.evtx | **4624 Logon Type 10** (Source IP/User)، **4778/4779** (Reconnect/Disconnect؛ IP و نام سیستم مبدأ) |
| RdpCoreTS/Operational | **131** (تلاش اتصال، Source IP)، **98** (اتصال موفق) |
| TerminalServices-RemoteConnectionManager/Operational | **1149** (Source IP/User). **نام کاربر خالی ممکن است نشانه Sticky Keys باشد** |
| TerminalServices-LocalSessionManager/Operational | **21، 22، 25** (Source IP/User)، **41** (User) |
| File/Registry | Prefetch، ShimCache، Amcache برای `rdpclip.exe` و `tstheme.exe` |

**مفاهیم SOC:**
- 4624 Type 10 رویداد Destination است؛ برای تعیین *از کجا به کجا* باید 1149/21/22/25 را کنار 4624 ببینم.
- 4778/4779 فقط Reconnect/Disconnect هستند و Logon اولیه را نشان نمی‌دهند **[افزوده]**.
- 1149 «اتصال شبکه برقرار شد» است و **لزوماً Logon موفق نیست** (احراز هویت بعداً انجام می‌شود) **[افزوده]**.

### ۲) Map Network Shares (`net.exe`) — به `C$` یا `ADMIN$`
**دستور:** `net use z: \\host\c$ /user:domain\username <password>`

**Source:**
- Security: **4648** (Credential جایگزین)
- `Microsoft-Windows-SmbClient%4Security.evtx`: **31001** (Logon ناموفق به مقصد: Destination Host، User، **Reason Code** مثل پسورد غلط)
- Registry: **MountPoints2** (`NTUSER\...\Explorer\MountPoints2`) برای Shareهای Map‌شده؛ **Shellbags** (`USRCLASS.DAT`) برای پوشه‌های راه‌دور که مهاجم با Explorer باز کرده
- ShimCache، BAM/DAM، Amcache، Prefetch برای `net.exe` و `net1.exe`
- User Profile: Shortcut و Jump List برای فایل‌های راه‌دور (اگر مهاجم دسترسی تعاملی/RDP داشته)

**Destination:**
- **4624 Type 3** (Source IP/User)
- **4672**
- **4776** (NTLM، اگر احراز هویت به Local System باشد: Source Host Name/User)
- **4768** (TGT) و **4769** (Service Ticket): **فقط روی Domain Controller**
- **5140** (Share Access)؛ **5145** (Auditing فایل‌های Share) ← **بسیار نویزی**
- File Creation: فایل‌های مهاجم (Malware) روی مقصد کپی شده. **Modified Time قبل از Creation Time** ← یعنی فایل کپی شده؛ **Creation Time = زمان کپی**
- **User Access Logging (فقط سرورها):** `C:\Windows\System32\LogFiles\Sum` ← User Name، Source IP، اولین و آخرین دسترسی

---

## ۳.۴ Remote Execution

### ۱) PsExec
**دستور:** `psexec.exe \\host -accepteula -d -c c:\temp\evil.exe`
**پروسس‌ها:** `psexec.exe` (مبدأ) ← `psexesvc.exe` (مقصد)

**Source:**
- Security: **4648**
- Registry: `NTUSER.DAT\Software\SysInternals\PsExec\EulaAccepted` ← **نشانه اینکه PsExec حداقل یک بار اجرا شده**
- ShimCache، BAM/DAM، Amcache، Prefetch `psexec.exe` (Prefetch ممکن است به فایل‌هایی که با `-c` کپی شدند اشاره کند)
- File Creation: `psexec.exe` چون **جزو ویندوز نیست**، باید دانلود/ساخته شده باشد

**Destination:**
- Security: **4648** (Connecting User، Process Name)؛ **4624 Type 3** (و **Type 2** اگر `-u` برای Credential جایگزین استفاده شود)؛ **4672**؛ **5140** (`ADMIN$` توسط PsExec)
- System: **7045** (نصب سرویس)
- Registry: ساخت سرویس `SYSTEM\CurrentControlSet\Services\PSEXESVC`؛ گزینه `-r` اجازه **تغییر نام سرویس** می‌دهد
- File: `psexesvc.exe` به‌طور پیش‌فرض در `ADMIN$` (= `C:\Windows`) قرار می‌گیرد، همراه با Payloadهایی مثل `evil.exe`؛ ساختار پروفایل کاربر ساخته می‌شود مگر با `-e`
- Prefetch: `psexesvc.exe-{hash}.pf`، `evil.exe-{hash}.pf`؛ ShimCache و Amcache برای `psexesvc.exe`
- UAL (سرورها)

### ۲) Scheduled Tasks
**دستورها:**
```
at \\host 13:00 "c:\temp\evil.exe"
schtasks /CREATE /TN taskname /TR c:\temp\evil.exe /SC once /RU "SYSTEM" /ST 13:00 /S host /U username
```
**Source:** Security **4648**؛ ShimCache، BAM/DAM، Amcache، Prefetch برای `at.exe` و `schtasks.exe`.

**Destination:**
- Security: **4624 Type 3**، **4672**، **4698** (ساخت Task)، **4702** (به‌روزرسانی)، **4699** (حذف)، **4700/4701** (فعال/غیرفعال)
- `Microsoft-Windows-TaskScheduler%4Operational.evtx`: **106** (ساخت)، **140** (به‌روزرسانی)، **141** (حذف)، **200/201** (اجرا/اتمام)
- File: `evil.exe`؛ فایل Job در `C:\Windows\Tasks`؛ **XML Task** در `C:\Windows\System32\Tasks` و `SysWOW64\Tasks`؛ تگ **Author** می‌تواند **نام سیستم مبدأ و نام کاربر سازنده** را نشان دهد
- Registry: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks` و `...\TaskCache\Tree\`
- Prefetch/ShimCache/Amcache برای `evil.exe`

### ۳) Services
**دستورها:**
```
sc \\host create servicename binpath= "c:\temp\evil.exe"
sc \\host start servicename
```
**Source:** ShimCache، BAM/DAM، Amcache، Prefetch برای `sc.exe`.

**Destination:**
- Security: **4624 Type 3**؛ **4697** (نصب سرویس در Security، *اگر فعال باشد*). پوستر تأکید می‌کند فعال‌کردن رویدادهای غیرپیش‌فرض مثل 4697 وقتی «فقط Security logها به سرور مرکزی فوروارد می‌شود» بسیار مفید است.
- System: **7034** (کرش غیرمنتظره)، **7035** (ارسال کنترل Start/Stop)، **7036** (Start/Stop شد)، **7040** (تغییر Start Type)، **7045** (سرویس نصب شد)
- File: `evil.exe` یا `evil.dll` (سرویس EXE یا DLL مخرب)
- Registry: `SYSTEM\CurrentControlSet\Services\` (سرویس جدید). ShimCache وجود سرویس EXE را ثبت می‌کند **مگر اینکه Service DLL باشد**
- Prefetch/Amcache برای `evil.exe`

### ۴) WMI/WMIC
**دستورها:**
```
wmic /node:host process call create "C:\temp\evil.exe"
Invoke-WmiMethod -Computer host -Class Win32_Process -Name create -Argument "c:\temp\evil.exe"
```
**پروسس‌ها:** `wmic.exe` (مبدأ) ← `wmiprvse.exe` (مقصد).

**Source:** Security **4648**؛ ShimCache، BAM/DAM، Amcache، Prefetch برای `wmic.exe`.

**Destination:**
- Security: **4624 Type 3**، **4672**
- `Microsoft-Windows-WMI-Activity%4Operational.evtx`: **5857** (زمان اجرای wmiprvse و مسیر Provider DLL؛ گاهی مهاجم Provider مخرب نصب می‌کند)، **5860** (Temporary Event Consumer)، **5861** (Permanent Event Consumer) ← معمولاً **Persistence**، ولی برای Remote Execution هم کاربرد دارد
- File: `evil.exe`، `evil.mof` (فایل MOF برای مدیریت WMI Repository)
- Prefetch: `scrcons.exe`، `mofcomp.exe`، `wmiprvse.exe`، `evil.exe`
- **تغییر غیرمجاز WMI Repository:** `C:\Windows\System32\wbem\Repository`
- ShimCache و Amcache برای همان فایل‌ها

### ۵) PowerShell Remoting (WinRM)
**دستورها:**
```
Enter-PSSession -ComputerName host
Invoke-Command -ComputerName host -ScriptBlock {Start-Process c:\temp\evil.exe}
```
**پروسس‌ها:** `powershell.exe` (مبدأ) ← `wsmprovhost.exe` (مقصد).

**Source:**
- Security: **4648**
- `Microsoft-Windows-WinRM%4Operational.evtx`: **161** (خطای احراز هویت راه‌دور)، **6** (WSMan Session initialize؛ Destination Host، Current User)، **8، 15، 16، 33** (بسته‌شدن Session)
- `Microsoft-Windows-PowerShell%4Operational.evtx`: **40961، 40962** (شروع محلی powershell.exe و User)، **8193 و 8194** (Session ساخته شد)، **8197** (Connect/Session بسته شد)
- ShimCache، BAM/DAM، Amcache، Prefetch برای `powershell.exe` (**اسکریپت‌های .ps1 که ظرف ۱۰ ثانیه از اجرا اجرا شوند در Prefetch ثبت می‌شوند**)
- **تاریخچه دستورات:** `C:\Users\<User>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt` ← در PS v5+ تا **۴۰۹۶ دستور** به‌ازای هر کاربر

**Destination:**
- Security: **4624 Type 3**، **4672**
- PowerShell/Operational: **4103، 4104** (Script Block Logging؛ در PS v5 اسکریپت‌های مشکوک را **به‌صورت پیش‌فرض** ثبت می‌کند و همه را در صورت Configure)، **53504** (کاربر احراز هویت‌شده)
- `Windows PowerShell.evtx`: **400/403** (`ServerRemoteHost` = شروع/پایان Remoting Session)، **800** (شامل بخشی از کد اسکریپت)
- WinRM/Operational: **91** (ساخت Session)، **142** (شکست عملیات WSMan)، **169** (کاربر احراز هویت‌شده)
- File: `evil.exe`؛ با `Enter-PSSession` ممکن است **پوشه پروفایل کاربر ساخته شود**
- Prefetch: `evil.exe`، `wsmprovhost.exe`؛ ShimCache: `wsmprovhost.exe`، `evil.exe`
- Registry: `SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell\ExecutionPolicy` ← **مهاجم ممکن است Execution Policy را به `Bypass` تغییر دهد**
- Amcache برای `wsmprovhost.exe` و `evil.exe`

## ۳.۵ جدول مقایسه تکنیک‌ها (برای حفظ)

| تکنیک | ابزار مبدأ ← مقصد | Logon در مقصد | شاخص اختصاصی مقصد | Registry اختصاصی |
|---|---|---|---|---|
| RDP | mstsc.exe ← rdpclip/tstheme | **Type 10** | 1149, 21/22/25, 131/98, 4778/4779 | Terminal Server Client\Servers (مبدأ) |
| Map Share | net.exe/net1.exe | **Type 3** | 5140 / 5145، 4776 / 4768 / 4769 | MountPoints2, Shellbags (مبدأ) |
| PsExec | psexec.exe ← psexesvc.exe | Type 3 (+2 با -u) | 7045، 5140 ADMIN$ | EulaAccepted (مبدأ)، Services\PSEXESVC |
| Sched Task | at/schtasks | Type 3 | 4698، TaskScheduler 106/200 | TaskCache\Tasks و Tree |
| Service | sc.exe | Type 3 | **7045، 4697** | Services\ |
| WMI | wmic ← wmiprvse | Type 3 | WMI-Activity 5857/5860/5861 | (Repository فایل‌سیستمی) |
| PS Remoting | powershell ← wsmprovhost | Type 3 | WinRM 91/169، PS 4103/4104/53504 | ExecutionPolicy |

## ۳.۶ نکته‌های اضافی پوستر

- **لاگ‌های Process Tracking و Sysmon** عمداً در پوستر نیامده، چون دید زیادی می‌دهند؛ البته به شرط اینکه **Overwrite یا پاک نشده** باشند.
- **آرتیفکت‌های File System پیشرفته:** File Carving، Volume Shadow Analysis، NTFS Log File Analysis برای بازیابی آرتیفکت‌های حذف‌شده (شامل Registry Hive و Event Log).
- **آرتیفکت‌های حافظه (Memory):** پروسس‌های در حال اجرای `rdpclip.exe`، `mstsc.exe`، `wsmprovhost.exe`؛ استخراج Command Line از `conhost.exe`؛ اتصال‌های شبکه و پورت‌ها (**445 برای SMB، 3389 برای RDP**)؛ **دستگاه‌های MUP** و **Named Pipe**.

---

# ۴. Evidence of Program Execution (هفت آرتیفکت)

## ۴.۱ جدول جامع

| آرتیفکت | مسیر | چه می‌دهد | محدودیت/نکته |
|---|---|---|---|
| **UserAssist** | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` | مسیر برنامه، **آخرین اجرا، تعداد اجرا، Focus Time و Focus Count** | فقط **اجرای GUI**؛ مقادیر **ROT-13** هستند؛ GUID: `CEBFF5CD` = فایل اجرایی، `F4E57C4B` = Shortcut (Win7+) |
| **BAM/DAM** | `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` و `...\dam\UserSettings\{SID}` | **مسیر کامل فایل اجرا‌شده + آخرین زمان اجرا** | Win10+؛ معمولاً حدود **یک هفته** داده؛ در Win10 1809+ زیرکلید `State` |
| **SRUM** | `C:\Windows\System32\SRU\SRUDB.dat` | تاریخچه **۳۰ تا ۶۰ روز**: برنامه اجراشده، کاربر مسئول، اتصال شبکه، **حجم Bytes ارسال/دریافت به‌ازای هر برنامه در هر ساعت** | Win8+؛ پایگاه ESE؛ سه جدول کلیدی (پایین) |
| **ShimCache** | `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` (XP: `AppCompatibility`) | مسیر کامل فایل اجرایی + **Last Modified Time** فایل | **وجود فایل در این کلید، اجرا را ثابت نمی‌کند**؛ تا ۱۰۲۴ ورودی (XP: ۹۶)؛ بعد از XP زمان اجرا ندارد؛ برای سرورها که داده اجرایی دیگر ندارند مفید است |
| **Jump Lists** | `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations` | برنامه‌های در حال استفاده و آیتم‌هایی که با آن‌ها باز شده | نام فایل = AppID؛ **Creation Time = اولین افزوده‌شدن آیتم** (اغلب اولین بازکردن)؛ **Modification Time = آخرین بار** |
| **Prefetch** | `C:\Windows\Prefetch` (`exename-hash.pf`) | **شاهد اجرا**؛ زمان اولین/آخرین اجرا؛ تعداد اجرا؛ Device و فایل‌های Handle‌شده | XP/Win7 حداکثر ۱۲۸ فایل؛ Win8+ حداکثر ۱۰۲۴؛ `EnablePrefetcher` (۰ = غیرفعال، ۳ = اجرای برنامه و Boot) |
| **Amcache.hve** | `C:\Windows\AppCompat\Programs\Amcache.hve` | برنامه‌های نصب‌شده، اجراشده (یا موجود)، درایورهای بارگذاری‌شده، **SHA1 هش** فایل‌ها، مسیر، اندازه، زمان Modify، **Compile Time**، Publisher | **نشانه حضور است، نه اثبات اجرا**؛ Win7+ |

## ۴.۲ جزئیات Prefetch (پرتکرارترین سؤال)
- **تاریخ ساخت فایل .pf ≈ اولین اجرا** (با خطای تقریباً ۱۰ ثانیه).
- **تاریخ تغییر .pf ≈ آخرین اجرا** (همان خطا).
- داخل فایل: **آخرین ۸ زمان اجرا** (Win8+؛ قبل از آن فقط یک زمان)، **Run Count** و فایل‌ها/دایرکتوری‌های ارجاع‌شده.
- مسیر و Hash در نام فایل باعث می‌شود **دو فایل هم‌نام از مسیرهای متفاوت** از هم تفکیک شوند.
- **اگر Prefetch روی سرور نباشد** (در Windows Server به‌صورت پیش‌فرض غیرفعال است [افزوده]) از ShimCache/Amcache/BAM استفاده کنید.

## ۴.۳ سه جدول SRUM

| GUID | محتوا |
|---|---|
| `{973F5D5C-1D90-4944-BE8E-24B94231A174}` | **Network Data Usage** |
| `{d10ca2fe-6fcf-4f6d-848e-b2e99266fa89}` | **Application Resource Usage** |
| `{DD6636C4-8929-4683-974E-22C046A43763}` | **Network Connectivity Usage** |

**کاربرد SOC [افزوده]:** SRUM نشان می‌دهد کدام برنامه چقدر داده ارسال کرده؛ برای شناسایی **Exfiltration** و برنامه مشکوک که حجم Upload بالا داشته مفید است.

## ۴.۴ «اجرا را ثابت می‌کند؟» (جدول کلیدی مصاحبه)

| آرتیفکت | اجرا را ثابت می‌کند؟ | زمان اجرا |
|---|---|---|
| Prefetch | **بله** | اولین + آخرین (تا ۸ زمان در Win8+) |
| UserAssist | بله (برای GUI) | آخرین + تعداد |
| BAM/DAM | بله | آخرین |
| SRUM | بله (فعالیت برنامه) | بازه ساعتی |
| Jump Lists | بله (برای استفاده کاربر از آیتم) | اولین/آخرین باز شدن آیتم |
| **ShimCache** | **خیر** (حضور فایل) | فقط Last Modified فایل |
| **Amcache** | **خیر** (حضور فایل) | زمان‌های Metadata؛ هش SHA1 ارزشمند است |

## ۴.۵ استفاده ترکیبی (الگوی استدلال) **[افزوده]**
1. **ShimCache/Amcache** ← «فایل `evil.exe` روی دیسک بوده».
2. **Prefetch/BAM** ← «اجرا شده؛ اولین و آخرین زمان».
3. **Amcache SHA1** ← استعلام TI.
4. **SRUM** ← «چه مقدار داده ارسال کرد؟».
5. **Event Log** (4688/Sysmon 1) ← Command Line و والد.
نتیجه: «حضور → اجرا → اثر شبکه → فرمان دقیق» = زنجیره قابل‌دفاع.

---

# ۵. جدول Event IDهای حیاتی (همه‌چیز در یک نگاه)

## Security.evtx
| ID | معنی | کجا مهم است |
|---|---|---|
| **4624** | Logon موفق (Type 3 = شبکه، Type 10 = RDP، Type 2 = تعاملی) | مقصد همه تکنیک‌ها |
| **4648** | Logon با Credential صریح/جایگزین | **مبدأ** تقریباً همه (RDP، net use، PsExec، Task، WMI، PS Remoting)؛ مقصد PsExec |
| **4672** | Logon با Privilege مدیریتی | مقصد؛ پیش‌نیاز C$/ADMIN$ |
| **4768** | درخواست TGT | فقط DC |
| **4769** | درخواست Service Ticket | فقط DC |
| **4776** | اعتبارسنجی NTLM | مقصد (NTLM) |
| **4778/4779** | Reconnect/Disconnect نشست RDP | مقصد RDP |
| **4697** | نصب سرویس (Security، در صورت فعال بودن) | سرویس‌ها |
| **4698/4699/4700/4701/4702** | ساخت/حذف/فعال/غیرفعال/به‌روزرسانی Scheduled Task | Task |
| **5140** | دسترسی به Share (ADMIN$ برای PsExec) | Map Share، PsExec |
| **5145** | بررسی فایل‌های Share (**نویزی**) | Map Share |

## System.evtx
| ID | معنی |
|---|---|
| **7045** | **سرویس جدید نصب شد** (PsExec، Service Exec) |
| 7034 | سرویس غیرمنتظره Crash کرد |
| 7035 | کنترل Start/Stop به سرویس رفت |
| 7036 | سرویس Start یا Stop شد |
| 7040 | Start Type سرویس تغییر کرد |

## کانال‌های اختصاصی
| کانال | IDها |
|---|---|
| TerminalServices-RDPClient/Operational | 1024، 1102 |
| RdpCoreTS/Operational | 131، 98 |
| TerminalServices-RemoteConnectionManager/Operational | **1149** |
| TerminalServices-LocalSessionManager/Operational | 21، 22، 25، 41 |
| SmbClient/Security | **31001** (Logon ناموفق به مقصد) |
| TaskScheduler/Operational | 106، 140، 141، 200، 201 |
| WMI-Activity/Operational | **5857، 5860، 5861** |
| WinRM/Operational | 6، 8، 15، 16، 33، 91، 142، 161، 169 |
| PowerShell/Operational | 40961، 40962، 8193، 8194، 8197، **4103، 4104**، 53504 |
| Windows PowerShell.evtx | 400، 403، 800 |

---

# ۶. سناریوهای شکار و ساخت Timeline

## سناریو A: PsExec
**خط زمانی مورد انتظار در مقصد:**
1. 4624 Type 3 (Source IP، User) + 4672
2. 5140 به `ADMIN$`
3. فایل `psexesvc.exe` در `C:\Windows`
4. **7045**: سرویس `PSEXESVC` (یا نام تغییرکرده با `-r`)
5. ثبت Registry: `Services\PSEXESVC`
6. Prefetch: `psexesvc.exe-*.pf` و Payload
7. حذف احتمالی فایل/سرویس بعد از اجرا ← ShimCache/Amcache/Prefetch ردپا می‌ماند

**شک ← اثبات:** 7045 با نام `PSEXESVC` + 5140 `ADMIN$` + Prefetch Payload ← احتمال بسیار بالای PsExec. تأیید با Command Line، فایل کپی‌شده و حساب مبدأ.

## سناریو B: RDP از ورکستیشن مشکوک
1. **Source:** 4648، RDPClient 1024/1102، Terminal Server Client\Servers، Jump List و Prefetch برای `mstsc.exe`، Bitmap Cache.
2. **Destination:** 1149 ← 4624 Type 10 ← 21/22/25 ← 98/131 ← Prefetch `rdpclip`/`tstheme`.
3. **Sticky Keys:** 1149 با نام کاربر خالی [نشانه]؛ بررسی `sethc.exe`/`utilman.exe` [افزوده].

## سناریو C: Scheduled Task راه‌دور
4624 T3 + 4672 ← 4698 ← TaskScheduler 106 ← XML در `System32\Tasks` (Author = مبدأ) ← 200/201 ← Prefetch Payload. اگر Task اجرا شد و بعداً حذف شد (4699/141)، `TaskCache` در رجیستری ممکن است ردپا داشته باشد [افزوده: Registry Remnant].

## سناریو D: PowerShell Remoting
مبدأ: WinRM 6 + PowerShell 8193/8194 + ConsoleHost_history.txt؛ مقصد: 4624 T3 + WinRM 91/169 + `wsmprovhost.exe` در Prefetch/ShimCache + 4103/4104 (متن اسکریپت).

## روش ۵ مرحله‌ای Scoping بعد از یافتن یک میزبان آلوده **[افزوده]**
۱. **Patient Zero:** اولین Logon/اجرا کجا بود؟
۲. **حساب‌ها:** کدام User/Credential استفاده شد؟ (4648، 4624، 4776/4768/4769)
۳. **Fan-out:** از این میزبان به کدام میزبان‌ها رفت؟ (Source Artifactها)
۴. **Fan-in:** از چه کسی به این میزبان آمد؟ (Destination Artifactها)
۵. **Persistence + Exfil:** سرویس/Task/WMI، SRUM و شبکه.

---

# ۷. ۳۰ سؤال و جواب مصاحبه‌ای

**۱. «Know Normal, Find Evil» یعنی چه؟**
باید Baseline پروسس‌های ویندوز را بدانم (مسیر، والد، تعداد، کاربر، زمان شروع) تا فقط Outlierها را بررسی کنم. مشاهده انحراف نشانه است؛ اثبات با شواهد مستقل (حافظه، هش/امضا، شبکه، لاگ) حاصل می‌شود.

**۲. پروسس Orphan یعنی چه و کدام‌ها عادی‌اند؟**
والدی که بعد از ساخت پروسس خارج شده. `csrss.exe`، `wininit.exe`، `winlogon.exe` (والد smss) و `explorer.exe` (والد userinit) عادی Orphan هستند.

**۳. نشانه‌های svchost.exe مخرب؟**
والد غیر services.exe، نبود `-k`، مسیر غیر System32، نام شبیه (`scvhost`)، کاربر غیرمعمول. بیش از ۵۰ نمونه عادی است (از Win10 1703 با RAM بالای 3.5GB).

**۴. چند نمونه lsass.exe باید باشد؟ چرا مهم است؟**
یکی؛ والد wininit؛ تقریباً بدون Child (استثنا EFS). lsass احراز هویت و Audit Policy و نوشتن Security Log را انجام می‌دهد و هدف Credential Dumping است. نمونه دوم یا Child یعنی مشکوک.

**۵. lsaiso.exe چیست و کِی باید باشد؟**
وقتی VBS/Credential Guard فعال است، Credential را ایزوله نگه می‌دارد. بدون VBS نباید وجود داشته باشد.

**۶. مسیر درست explorer.exe؟**
`%SystemRoot%\explorer.exe` نه System32.

**۷. تفاوت تعداد csrss و smss؟**
smss: یک Master + Child موقت برای هر Session که خارج می‌شود. csrss: ≥۲ دائمی (یکی به‌ازای هر Session).

**۸. taskhostw.exe چه می‌کند؟ والدش؟**
میزبان Scheduled Taskها؛ والد svchost؛ Taskهای پیش‌فرض Windows 10+ امضای Microsoft دارند.

**۹. RuntimeBroker چیست؟**
واسطه اپ‌های UWP و Windows API؛ والد svchost؛ حدوداً یکی به‌ازای هر اپ UWP.

**۱۰. چرا مهاجمان از Lateral Movement بی‌نیاز نیستند؟**
برای رسیدن به هدف، Credential یا داده‌ها (مثلاً DC) باید از سیستم اولیه به سیستم‌های دیگر بروند. پس شکار آن Scoping را سریع می‌کند و گام بعدی را پیش‌بینی.

**۱۱. Source و Destination چه فرقی دارند؟**
Source: ابزار اجراشده و ردّ مقصد (4648، ShimCache/Prefetch ابزار). Destination: Logon، ساخت سرویس/Task/پروسس، فایل‌های کپی‌شده.

**۱۲. 4648 در کدام سمت است و چه می‌گوید؟**
اغلب Source؛ Logon با Credential جایگزین؛ شامل کاربر فعلی، کاربر جایگزین، Host/IP مقصد و Process Name.

**۱۳. چرا 4672 مهم است؟**
نشان‌دهنده Logon با Privilege مدیریتی و پیش‌نیاز دسترسی به `C$` و `ADMIN$`.

**۱۴. نشانه‌های PsExec؟**
مبدأ: `EulaAccepted` در NTUSER، Prefetch `psexec.exe`. مقصد: 4624 T3 + 5140 ADMIN$ + 7045 (PSEXESVC) + `psexesvc.exe` در `C:\Windows` + Prefetch. `-r` نام سرویس را تغییر می‌دهد، پس فقط به اسم PSEXESVC اکتفا نکنید.

**۱۵. RDP را در مقصد با چه لاگ‌هایی ثابت می‌کنید؟**
4624 Type 10، 1149، 21/22/25 (LocalSessionManager)، 98/131 (RdpCoreTS)، 4778/4779. 1149 با نام کاربر خالی می‌تواند Sticky Keys باشد.

**۱۶. در مبدأ RDP چه شواهدی می‌ماند؟**
RDPClient 1024/1102، کلید `Terminal Server Client\Servers`، UserAssist/RecentApps/Jump List/Prefetch برای mstsc، Bitmap Cache و Default.rdp.

**۱۷. Bitmap Cache برای چیست؟**
ذخیره تکه‌تصاویر صفحه نشست RDP کلاینت (`bcache##.bmc`، `cache####.bin`)؛ می‌تواند حتی محتوای دیده‌شده در نشست را بازسازی کند.

**۱۸. 4776 و 4768/4769 چه فرقی دارند؟**
4776: اعتبارسنجی NTLM در سیستمی که احراز هویت می‌کند. 4768/4769: Kerberos TGT/Service Ticket و فقط روی DC.

**۱۹. 5140 و 5145؟**
5140: دسترسی به Share (ADMIN$ برای PsExec). 5145: بررسی دسترسی به فایل‌های Share، بسیار نویزی.

**۲۰. شاهد Scheduled Task راه‌دور؟**
4624 T3 + 4672 + 4698/4702 + TaskScheduler 106/140/200/201 + XML در `System32\Tasks` (تگ Author) + TaskCache رجیستری + Prefetch Payload.

**۲۱. تفاوت 7045 و 4697؟**
7045 در System log (پیش‌فرض)، 4697 در Security log و فقط وقتی Audit فعال باشد؛ در محیطی که فقط Security فوروارد می‌شود 4697 حیاتی است.

**۲۲. WMI Lateral Movement را چطور می‌بینید؟**
4624 T3 + 4672 + WMI-Activity 5857/5860/5861 + Prefetch `wmiprvse/scrcons/mofcomp` + تغییر WMI Repository + فایل `.mof`.

**۲۳. PowerShell Remoting؟**
مبدأ: WinRM 6، PS 8193/8194، ConsoleHost_history.txt. مقصد: `wsmprovhost.exe`، WinRM 91/169، PS 4103/4104/53504، Windows PowerShell 400/403/800.

**۲۴. Script Block Logging در PS v5؟**
به‌صورت پیش‌فرض اسکریپت‌های مشکوک را ثبت می‌کند و با Configure همه را. (4104)

**۲۵. تفاوت ShimCache و Prefetch؟**
ShimCache: حضور فایل، بدون زمان اجرا، ثابت‌کننده اجرا نیست (تا ۱۰۲۴ ورودی). Prefetch: شاهد اجرا با زمان‌ها و Run Count.

**۲۶. چرا Amcache ارزشمند است؟**
SHA1 هش اجراییِ‌ها و درایورها، مسیر، Compile Time، Publisher؛ برای TI. ولی حضور را می‌گوید نه اجرا.

**۲۷. BAM/DAM چیست؟**
آخرین اجرای برنامه (مسیر کامل) در Win10+، حدود یک هفته داده.

**۲۸. UserAssist چه فرقی با Prefetch دارد؟**
UserAssist: اجرای GUI به‌ازای کاربر (ROT-13، Run Count، Focus Time). Prefetch: به‌ازای برنامه/سیستم و شامل فایل‌های ارجاع‌شده.

**۲۹. SRUM به چه کار می‌آید؟**
تاریخچه ۳۰–۶۰ روز برنامه‌ها، کاربر و **حجم شبکه** به‌ازای هر برنامه در هر ساعت؛ برای Exfiltration و اثبات فعالیت قدیمی.

**۳۰. اگر مهاجم لاگ‌ها را پاک کند چه می‌کنید؟**
به آرتیفکت‌های مستقل می‌روم (Prefetch، ShimCache، Amcache، BAM، SRUM، Registry)، به SIEM/لاگ فوروارد‌شده، به Volume Shadow/Carving و حافظه. (پوستر: File Carving، VSS و NTFS Log File برای بازیابی.)

---

# ۸. کارت‌های حفظی و دام‌های مصاحبه

## ۸.۱ ۱۰ عدد/حقیقت طلایی
1. explorer.exe در `%SystemRoot%` (نه System32).
2. lsass: یک نمونه، تقریباً بدون Child.
3. lsaiso فقط با VBS.
4. csrss ≥۲؛ smss Child موقت.
5. بیش از ۵۰ svchost عادی است.
6. Type 3 = شبکه، Type 10 = RDP.
7. 4672 ← دسترسی `C$`/`ADMIN$`.
8. 7045 ← سرویس جدید؛ 4697 ← Security (باید فعال شود).
9. ShimCache و Amcache اجرا را ثابت نمی‌کنند.
10. Prefetch: ≤۱۰۲۴ فایل Win8+، ۸ زمان اجرا، Creation = اولین.

## ۸.۲ دام‌ها (Pitfalls)
- «Orphan بودن = مشکوک» **غلط**؛ برای چند پروسس سیستمی عادی است.
- «نام درست = پروسس درست» **غلط**؛ مسیر، والد و امضا را هم ببینید.
- «ShimCache دارد پس اجرا شده» **غلط**.
- «4624 Type 3 = حمله» **غلط**؛ الگو (یک حساب، چند هاست، زمان غیرعادی) مهم است.
- «5145 را برای هر Alert استفاده کنیم» **غلط**؛ نویز بالا.
- «1149 = Logon موفق RDP» **تقریباً غلط** [افزوده]؛ اتصال شبکه است. با 4624 T10 / 21 / 22 تأیید کنید.
- «Prefetch همیشه هست» **غلط**؛ ممکن است غیرفعال باشد (`EnablePrefetcher`) یا روی سرور نباشد.
- «نبود لاگ = نبود حمله» **غلط**؛ لاگ ممکن است پاک شده باشد؛ آرتیفکت‌های دیگر را بررسی کنید.

## ۸.۳ قالب پاسخ ۳ جمله‌ای (برای هر سؤال)
1. **تعریف:** «X یعنی ...»
2. **نشانه/ردپا:** «در لاگ/رجیستری/فایل ... دیده می‌شود: ...»
3. **ارزیابی SOC:** «این نشانه است؛ برای اثبات ... را بررسی می‌کنم و اگر تأیید شد ... اقدام می‌کنم.»

## ۸.۴ مثال پاسخ جامع به سؤال باز «یک هاست مشکوک به PsExec دارید، چه می‌کنید؟»
«ابتدا در **مقصد** دنبال 7045 با نام سرویس مشکوک (PSEXESVC یا نام تغییرکرده) و `psexesvc.exe` در `C:\Windows` می‌گردم، سپس 4624 Type 3 و 4672 و 5140 روی `ADMIN$` را برای شناسایی IP و حساب مبدأ بررسی می‌کنم. با Prefetch و Amcache می‌بینم چه Payloadی اجرا شد و هش آن را به TI می‌دهم. در **مبدأ** دنبال `EulaAccepted` و Prefetch `psexec.exe` و 4648 می‌گردم و از آنجا Fan-out را مشخص می‌کنم. هر یافته‌ای تا وقتی با چند منبع تأیید نشده در سطح «مشکوک» می‌ماند؛ در صورت تأیید، میزبان را ایزوله و Credential حساب مورد استفاده را Reset می‌کنم.»
