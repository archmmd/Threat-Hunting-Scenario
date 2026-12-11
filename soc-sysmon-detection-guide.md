# مرجع جامع و تخصصی Event IDهای Sysmon (با رویکرد تحلیل SOC و شکار تهدید)

> این مستند برای تحلیلگران مرکز عملیات امنیت (SOC Tier 1 & Tier 2)، شکارچیان تهدید (Threat Hunters) و مهندسان تشخیص (Detection Engineers) تدوین شده است. در ابتدا **فهرست کامل تمامی Event IDهای Sysmon (نسخه ۱۵ به بالا)** ارائه شده و سپس رویدادهای کلیدی همراه با **فیلدهای حیاتی**، **سناریوهای سوءاستفاده مهاجمان (MITRE ATT&CK)**، **نشانه‌های فعالیت مخرب (Detection Artifacts)** و **روش تفکیک فعالیت عادی از حمله** تشریح شده‌اند.

## فهرست کامل تمامی Event IDهای Sysmon

در جدول زیر، تمام رویدادهای تعریف‌شده در ابزار Sysmon (از نسخه ۱ تا ۱۵+) به ترتیب شماره فهرست شده‌اند:

| Event ID | نام رسمی رویداد (Event Name) | توضیح کوتاه و کاربرد | 
| ----- | ----- | ----- | 
| **1** | **Process Creation** | ثبت ایجاد هر پروسس جدید به همراه هش، والد و خط فرمان | 
| **2** | **A process changed a file creation time** | تغییر زمان ایجاد فایل (تشخیص تکنیک Timestomping) | 
| **3** | **Network connection** | ثبت اتصالات شبکه TCP/UDP به تفکیک پروسس ایجادکننده | 
| **4** | **Sysmon service state changed** | تغییر وضعیت سرویس Sysmon (شروع یا توقف سرویس) | 
| **5** | **Process terminated** | ثبت زمان دقیق خاتمه یافتن یک پروسس | 
| **6** | **Driver loaded** | بارگذاری درایور در سطح کرنل به همراه هش و وضعیت امضای دیجیتال | 
| **7** | **Image loaded** | بارگذاری ماژول‌ها و کتابخانه‌های پویا (`DLL`) توسط پروسس‌ها | 
| **8** | **CreateRemoteThread** | ایجاد نخ اجرایی (Thread) توسط یک پروسس در فضای حافظه پروسس دیگر | 
| **9** | **RawAccessRead** | خواندن مستقیم و خام از دیسک با دور زدن لایه سیستم‌فایل | 
| **10** | **ProcessAccess** | دسترسی یک پروسس به پروسس دیگر (مانند خواندن حافظه `lsass.exe`) | 
| **11** | **FileCreate** | ایجاد فایل جدید یا بازنویسی روی فایل موجود | 
| **12** | **RegistryEvent (Object create and delete)** | ایجاد یا حذف کلیدها و مقادیر در رجیستری ویندوز | 
| **13** | **RegistryEvent (Value Set)** | تنظیم یا تغییر مقدار در کلیدهای رجیستری | 
| **14** | **RegistryEvent (Key and Value Rename)** | تغییر نام کلیدها یا مقادیر رجیستری | 
| **15** | **FileCreateStreamHash** | ایجاد جریان داده جایگزین (`ADS`) در NTFS و ثبت هش آن | 
| **16** | **ServiceConfigurationChange** | تغییر در پیکربندی یا قوانین (Rules) در حال اجرای Sysmon | 
| **17** | **PipeEvent (Pipe Created)** | ایجاد یک Named Pipe برای ارتباط بین پروسس‌ها | 
| **18** | **PipeEvent (Pipe Connected)** | اتصال یک پروسس به یک Named Pipe موجود | 
| **19** | **WmiEvent (WmiEventFilter activity detected)** | ثبت شرط (Filter) در اشتراک‌های دائمی WMI | 
| **20** | **WmiEvent (WmiEventConsumer activity detected)** | ثبت عمل (Consumer) در اشتراک‌های دائمی WMI | 
| **21** | **WmiEvent (WmiEventConsumerToFilter activity detected)** | اتصال شرط به عمل در اشتراک‌های دائمی WMI | 
| **22** | **DNSEvent (DNS query)** | ثبت کوئری‌های DNS ارسال‌شده و پاسخ آن‌ها به تفکیک پروسس | 
| **23** | **FileDelete (File Delete archived)** | حذف فایل همراه با ذخیره یک نسخه از فایل در پوشه آرشیو Sysmon | 
| **24** | **ClipboardChange (New content in the clipboard)** | تغییر محتوای کلیپ‌بورد و ذخیره محتوای متنی یا فایل (در صورت پیکربندی) | 
| **25** | **ProcessTampering (Process image change)** | دستکاری تصویر پروسس در حافظه (مانند Process Hollowing / Herpaderping) | 
| **26** | **FileDeleteDetected (File Delete logged)** | ثبت رویداد حذف فایل و هش آن (بدون آرشیو کردن خود فایل) | 
| **27** | **FileBlockExecutable** | مسدودسازی ایجاد فایل‌های اجرایی (`.exe`، `.dll`) در مسیرهای مشخص‌شده | 
| **28** | **FileBlockShredding** | مسدودسازی ابزارهای پاک‌سازی امن فایل (File Shredding) در مسیرهای مشخص‌شده | 
| **29** | **FileExecutableDetected** | شناسایی ایجاد فایل اجرایی جدید در سیستم (بدون مسدودسازی) | 
| **255** | **Error** | ثبت خطاهای داخلی سرویس Sysmon (مثلاً خطا در فیلتر یا کمبود حافظه) | 

## جایگاه Sysmon در معماری پایش و شکار تهدید

ابزار **System Monitor (Sysmon)** از مجموعه Sysinternals مایکروسافت، یک سرویس و درایور کرنل است که رویدادهای سیستم‌عامل ویندوز را با سطح جزئیاتی بسیار فراتر از لاگ‌های پیش‌فرض ویندوز (Security Log) در مسیر زیر ثبت می‌کند:

* `Applications and Services Logs -> Microsoft -> Windows -> Sysmon -> Operational`

| قابلیت کلیدی | لاگ پیش‌فرض ویندوز (Security Log) | لاگ Sysmon | 
| ----- | ----- | ----- | 
| **هش فایل‌های اجرایی** | ثبت نمی‌شود | ثبت خودکار (`MD5`، `SHA256`، `IMPHASH`) | 
| **اتصالات شبکه به تفکیک پروسس** | نیاز به WFP Auditing (بسیار پرحجم و پیچیده) | ثبت دقیق IP، پورت و نام دامنه برای هر پروسس (Event 3 و 22) | 
| **تزریق کد در حافظه (Injection)** | ثبت نمی‌شود | ثبت دسترسی بین پروسس‌ها و ایجاد Thread راه‌دور (Event 8 و 10) | 
| **تغییرات رجیستری** | نیازمند تنظیم دقیق SACL روی تک‌تک کلیدها | پایش متمرکز ساخت و تغییر مقادیر کلیدی رجیستری (Event 12، 13، 14) | 
| **جریان‌های داده جایگزین (ADS)** | ثبت نمی‌شود | ثبت ساخت و هش جریان‌های پنهان فایل (Event 15) | 

# بخش ۱: رویدادهای مرتبط با پروسس‌ها و اجرای کد (Process & Execution Events)

## ۱. Event ID 1: Process Creation (ایجاد پردازش جدید)

**مفهوم فنی:** هر زمان که یک پروسس جدید در سیستم ایجاد شود، این رویداد ثبت می‌شود. این رویداد مهم‌ترین منبع داده برای بازسازی زنجیره اجرای حملات (Process Tree) است.

* **فیلدهای حیاتی:** `Image`، `CommandLine`، `ParentImage`، `ParentCommandLine`، `User`، `IntegrityLevel`، `Hashes`، `OriginalFileName`، `CurrentDirectory`، `ProcessGuid` و `ParentProcessGuid`.

* **نگاشت MITRE ATT&CK:** `T1059` (Command and Scripting Interpreter)، `T1036` (Masquerading)، `T1218` (System Binary Proxy Execution).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **رابطه Parent-Child غیرعادی:**

   * برنامه‌های آفیس (`WINWORD.EXE`، `EXCEL.EXE`، `OUTLOOK.EXE`) که مفسرهای خط فرمان (`cmd.exe`، `powershell.exe`، `mshta.exe`، `wscript.exe`) را اجرا می‌کنند.

   * پروسس‌های وب‌سرور (`w3wp.exe`، `httpd.exe`، `java.exe`) که به `cmd.exe` یا `whoami.exe` منشعب می‌شوند (نشانه قطعی Webshell یا RCE).

   * `svchost.exe` که بدون والد `services.exe` یا بدون پارامتر `-k` اجرا شده باشد.

2. **جعل نام فایل (Masquerading):** عدم تطابق بین نام فایل روی دیسک (`Image`) و نام اصلی درج‌شده در هدر PE فایل (`OriginalFileName`)؛ مثلاً فایل `svchost.exe` در مسیر `C:\Users\Public\` که `OriginalFileName` آن `mimikatz.exe` یا `nc.exe` است.

3. **اجرا از مسیرهای غیرمعمول و قابل‌نوشتن:** اجرای فایل‌های باینری از مسیرهایی مانند `C:\Temp\`، `C:\Users\Public\`، `C:\ProgramData\`، `%AppData%` یا `Recycle.Bin`.

4. **آرگومان‌های مبهم‌سازی‌شده و ابزارهای داخلی (LOLBins):**

   * اجرای PowerShell با پارامترهای `-enc` / `-EncodedCommand`، `-w hidden`، `-ep bypass` یا `IEX (New-Object Net.WebClient).DownloadString(...)`.

   * سوءاستفاده از باینری‌های بومی ویندوز مانند `certutil.exe -urlcache -split -f` (دانلود فایل)، `rundll32.exe`، `regsvr32.exe /s /n /u /i:` یا `mshta.exe http://...`.

```
# نمونه کوئری شکار تهدید در ELK (KQL)
event.code: "1" and (
  (process.parent.name: ("winword.exe" or "excel.exe" or "w3wp.exe") and process.name: ("cmd.exe" or "powershell.exe")) or
  (process.name: "powershell.exe" and process.command_line: (*-enc* or *DownloadString* or *FromBase64String*))
)

```

## ۲. Event ID 5: Process Terminated (خاتمه پردازش)

**مفهوم فنی:** زمان دقیق پایان یافتن یک پروسس را با استفاده از `ProcessGuid` ثبت می‌کند.

* **کاربرد در SOC:** بررسی طول عمر پروسس‌ها (پروسس‌های کوتاه‌مدت که برای اجرای یک دستور و خروج سریع ساخته می‌شوند) و تشخیص متوقف شدن ناگهانی پروسس‌های امنیتی (مانند سرویس‌های EDR یا آنتی‌ویروس) توسط بدافزار (`T1562.001`).

## ۳. Event ID 6 و 7: Driver Loaded و Image Loaded (بارگذاری درایور و DLL)

**مفهوم فنی:**

* **Event ID 6 (`DriverLoaded`):** بارگذاری درایور در سطح هسته (Kernel) را ثبت می‌کند؛ برای شناسایی حملات **BYOVD (Bring Your Own Vulnerable Driver)** جهت غیرفعال کردن EDR حیاتی است.

* **Event ID 7 (`ImageLoaded`):** هر زمان که یک پروسس، یک کتابخانه پویا (`DLL`) یا ماژول را در حافظه بارگذاری کند، ثبت می‌شود.

* **فیلدهای حیاتی:** `Image` (پروسس بارگذاری‌کننده)، `ImageLoaded` (مسیر DLL/Driver)، `Signed`، `Signature`، `SignatureStatus`، `Hashes`.

* **نگاشت MITRE ATT&CK:** `T1574.001` (DLL Search Order Hijacking)، `T1574.002` (DLL Side-Loading)، `T1068` (Exploitation for Privilege Escalation).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **DLL Side-Loading / Hijacking:** بارگذاری یک DLL بدون امضای دیجیتال (`Signed: false`) از یک پوشه غیراستاندارد (مانند `AppData` یا پوشه دانلود) توسط یک برنامه معتبر و امضاشده ویندوز یا نرم‌افزارهای معروف.

2. **بارگذاری ماژول‌های حساس توسط پروسس‌های غیرمرتبط:** بارگذاری کتابخانه‌های مرتبط با شبکه (`wininet.dll`، `ws2_32.dll`) یا مدیریت اعتبارنامه (`vaultcli.dll`، `samlib.dll`) توسط پروسس‌هایی که ذاتاً نیازی به آن‌ها ندارند (مثلاً `notepad.exe` یا `calc.exe`) که نشانه تزریق کد در آن پروسس است.

3. **Unmanaged PowerShell:** بارگذاری ماژول‌های `clr.dll` و `mscoree.dll` (موتور .NET) توسط پروسس‌های غیر .NET مانند `rundll32.exe` یا `svchost.exe` برای اجرای کدهای C# یا PowerShell در حافظه بدون اجرای `powershell.exe`.

# بخش ۲: رویدادهای تزریق در حافظه و دسترسی بین پروسس‌ها (Memory & Injection Events)

## ۴. Event ID 8: CreateRemoteThread (ایجاد نخ اجرایی در پروسس دیگر)

**مفهوم فنی:** زمانی ثبت می‌شود که یک پروسس (`SourceImage`) اقدام به ایجاد یک Thread در فضای حافظه پروسس دیگری (`TargetImage`) کند (فراخوانی API `CreateRemoteThread`).

* **فیلدهای حیاتی:** `SourceImage`، `TargetImage`، `NewThreadId`، `StartAddress`، `StartModule`، `StartFunction`.

* **نگاشت MITRE ATT&CK:** `T1055.001` (Dynamic-link Library Injection)، `T1055.003` (Thread Execution Hijacking).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **فیلد `StartModule` خالی یا خارج از ماژول‌های استاندارد:** در تزریق‌های پیشرفته (مانند Shellcode Injection یا Reflective DLL Injection)، آدرس شروع Thread (`StartAddress`) به ناحیه‌ای از حافظه اشاره می‌کند که متعلق به هیچ DLL ثبت‌شده‌ای روی دیسک نیست؛ در نتیجه فیلد `StartModule` خالی است.

2. **تزریق به پروسس‌های حیاتی سیستم:** پروسس‌های ناشناس یا برنامه‌های کاربری که در `lsass.exe`، `winlogon.exe`، `explorer.exe` یا `svchost.exe` اقدام به ساخت Thread می‌کنند.

3. **تفکیک False Positive:** برخی نرم‌افزارهای مشروع (مانند آنتی‌ویروس‌ها، ابزارهای Accessibility یا ماژول‌های ویندوز مانند `csrss.exe`) از این مکانیزم استفاده می‌کنند؛ بنابراین بررسی `SourceImage` و وضعیت امضای آن ضروری است.

## ۵. Event ID 10: ProcessAccess (دسترسی یک پروسس به پروسس دیگر)

**مفهوم فنی:** زمانی که یک پروسس تلاش می‌کند با فراخوانی API `OpenProcess` یک Handle به پروسس دیگری باز کند تا حافظه آن را بخواند یا در آن بنویسد.

* **فیلدهای حیاتی:** `SourceImage`، `TargetImage`، `GrantedAccess` (بیت‌ماسک سطح دسترسی)، `CallTrace` (پشته فراخوانی DLLها).

* **نگاشت MITRE ATT&CK:** `T1003.001` (OS Credential Dumping: LSASS Memory)، `T1055` (Process Injection).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **سرقت اعتبارنامه از LSASS (Credential Dumping):**

   * `TargetImage` برابر با `C:\Windows\System32\lsass.exe` است.

   * مقادیر `GrantedAccess` مشکوک و رایج برای خواندن حافظه LSASS عبارت‌اند از: `0x1010` (`PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION`)، `0x1410`، `0x1438`، `0x143a` و `0x1fffff` (`PROCESS_ALL_ACCESS` — رایج در نسخه‌های قدیمی Mimikatz).

2. **فیلد `CallTrace` حاوی `UNKNOWN`:** اگر در زنجیره فراخوانی (`CallTrace`) عبارت `UNKNOWN` دیده شود، نشان‌دهنده آن است که کد درخواست‌دهنده دسترسی از یک ناحیه حافظه تخصیص‌یافته (Shellcode یا Cobalt Strike Beacon) اجرا شده و نه از یک فایل باینری استاندارد.

3. **ایجاد Dump از حافظه LSASS:** دسترسی `rundll32.exe` (با ماژول `comsvcs.dll` و تابع `MiniDump`) یا ابزارهایی مانند `procdump.exe` به پروسس `lsass.exe`.

## ۶. Event ID 25: ProcessTampering (دستکاری تصویر پروسس در حافظه)

**مفهوم فنی:** این رویداد تکنیک‌های پیشرفته‌ای را شناسایی می‌کند که در آن‌ها مهاجم محتوای یک پروسس را در حافظه تغییر می‌دهد تا سیستم‌عامل و ابزارهای امنیتی تصور کنند برنامه دیگری در حال اجراست.

* **فیلدهای حیاتی:** `Image`، `Type` (معمولاً `Image is replaced` یا `Image is locked`).

* **نگاشت MITRE ATT&CK:** `T1055.012` (Process Hollowing)، `T1055.013` (Process Doppelgänging)، `T1055.015` (Process Herpaderping).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

* وقوع این رویداد به‌خودی‌خود یک **هشدار بسیار باارزش (High-Fidelity Alert)** است؛ زیرا تقریباً هیچ برنامه عادی و مشروعی تصویر خود را در حافظه با روش Hollowing یا Herpaderping جایگزین نمی‌کند.

# بخش ۳: رویدادهای شبکه و DNS (Network & DNS Events)

## ۷. Event ID 3: Network Connection (برقراری اتصال شبکه)

**مفهوم فنی:** اتصالات شبکه (TCP و UDP) را به همراه پروسس دقیق ایجادکننده آن‌ها ثبت می‌کند. (به‌صورت پیش‌فرض غیرفعال است و باید در Config فعال شود).

* **فیلدهای حیاتی:** `Image`، `User`، `Protocol`، `Initiated` (`true` برای خروجی، `false` برای ورودی)، `SourceIp`، `SourcePort`، `DestinationIp`، `DestinationHostname`، `DestinationPort`.

* **نگاشت MITRE ATT&CK:** `T1071` (Application Layer Protocol)، `T1021` (Remote Services)، `T1572` (Protocol Tunneling).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **اتصال خروجی از باینری‌های غیرشبکه‌ای (LOLBins):** برقراری اتصال به اینترنت (`Initiated: true`) توسط `notepad.exe`، `calc.exe`، `regsvr32.exe`، `rundll32.exe`، `mshta.exe` یا `wmic.exe`.

2. **اتصال پروسس‌های اسکریپتی:** برقراری اتصال خروجی توسط `powershell.exe`، `cmd.exe`، `wscript.exe` یا `cscript.exe` به آدرس‌های IP خارجی.

3. **پورت‌های غیرمتعارف و حرکت جانبی (Lateral Movement):**

   * برقراری اتصال روی پورت‌های استاندارد وب (`80` یا `443`) از طریق پروسس‌های غیرمرورگر و به IPهای بدون دامنه (Direct IP Connection).

   * ترافیک خروجی از یک ایستگاه کاری (Workstation) به سمت ایستگاه‌های کاری دیگر روی پورت‌های مدیریتی `445` (SMB)، `3389` (RDP)، `5985`/`5986` (WinRM) یا `135` (RPC).

4. **الگوی Beaconing (C2):** اتصالات منظم و دوره‌ای (مثلاً هر ۶۰ ثانیه با Jitter کم) از یک پروسس به یک مقصد ثابت خارجی.

## ۸. Event ID 22: DNSEvent (درخواست‌های DNS)

**مفهوم فنی:** هر زمان که یک پروسس یک کوئری DNS ارسال کند، نام دامنه درخواست‌شده و پاسخ (IPهای بازگشتی) را همراه با نام پروسس ثبت می‌کند.

* **فیلدهای حیاتی:** `Image`، `QueryName`، `QueryStatus`، `QueryResults`.

* **نگاشت MITRE ATT&CK:** `T1071.004` (Application Layer Protocol: DNS)، `T1568.002` (Domain Generation Algorithms).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **DNS Tunneling:** وجود کوئری‌هایی با طول بسیار زیاد و آنتروپی (تصادفی بودن کاراکترها) بالا در زیردامنه (مثلاً `a8f9c2d1e4b7...attacker.com`) که برای انتقال داده یا C2 استفاده می‌شوند.

2. **الگوریتم‌های تولید دامنه (DGA):** ارسال ده‌ها کوئری ناموفق (`QueryStatus` غیرصفر / NXDOMAIN) به دامنه‌های بی‌معنی و تصادفی در بازه زمانی کوتاه توسط یک پروسس واحد.

3. **درخواست به دامنه‌های سرویس‌های ابری/اشتراک‌گذاری توسط پروسس‌های مشکوک:** استعلام دامنه‌هایی مانند `pastebin.com`، `raw.githubusercontent.com`، `ngrok.io` یا `discord.com` توسط `powershell.exe` یا `rundll32.exe`.

# بخش ۴: رویدادهای فایل، زمان‌بندی و جریان‌های داده (File & Stream Events)

## ۹. Event ID 2 و 11: FileCreateTime و FileCreate (ایجاد فایل و Timestomping)

**مفهوم فنی:**

* **Event ID 2 (`FileCreateTime`):** زمانی ثبت می‌شود که یک پروسس عمداً تاریخ ایجاد (`CreationTime`) یک فایل را تغییر دهد (تکنیک **Timestomping** برای هم‌زمان نشان دادن فایل بدافزار با فایل‌های قدیمی سیستم‌عامل و فریب تحلیلگر).

* **Event ID 11 (`FileCreate`):** زمان ساخت یک فایل جدید یا بازنویسی روی فایل موجود را ثبت می‌کند.

* **فیلدهای حیاتی:** `Image` (پروسس سازنده/تغییردهنده)، `TargetFilename`، `CreationUtcTime`، `PreviousCreationUtcTime`.

* **نگاشت MITRE ATT&CK:** `T1070.006` (Timestomp)، `T1105` (Ingress Tool Transfer)، `T1505.003` (Web Shell)، `T1547.001` (Startup Folder).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **Timestomping (Event 2):** تغییر تاریخ ایجاد فایل‌های اجرایی (`.exe`، `.dll`) در مسیرهای سیستم یا پوشه‌های عمومی توسط پروسس‌های غیرنصب‌کننده.

2. **استقرار Webshell (Event 11):** ساخت فایل‌هایی با پسوند `.aspx`، `.ashx`، `.php` یا `.jsp` در دایرکتوری‌های عمومی وب (`C:\inetpub\wwwroot\`) توسط پروسس وب‌سرور (`w3wp.exe`).

3. **ماندگاری در پوشه Startup:** ایجاد فایل‌های `.lnk`، `.bat`، `.vbs` یا `.exe` در مسیر `...\Microsoft\Windows\Start Menu\Programs\Startup` توسط پروسس‌های غیرنصب‌کننده.

4. **ریختن بدافزار (Dropper Activity):** ایجاد فایل‌های اجرایی (`.exe`، `.dll`، `.sys`) در مسیرهای موقت (`\Temp\`، `\AppData\Local\Temp\`) توسط برنامه‌های آفیس (`WINWORD.EXE`)، مرورگرها یا مفسرهای اسکریپت.

## ۱۰. Event ID 15: FileCreateStreamHash (ایجاد جریان داده جایگزین — ADS)

**مفهوم فنی:** در سیستم‌فایل NTFS، هر فایل می‌تواند علاوه‌بر جریان اصلی داده، جریان‌های پنهانی به نام **Alternate Data Streams (ADS)** داشته باشد (با سینتکس `file.txt:hidden.exe`). این رویداد ایجاد ADS و هش آن را ثبت می‌کند.

* **فیلدهای حیاتی:** `Image`، `TargetFilename` (حاوی علامت `:` بعد از نام فایل)، `Hash`، `Contents` (در صورت متنی بودن جریان).

* **نگاشت MITRE ATT&CK:** `T1564.004` (Hide Artifacts: NTFS File Attributes).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **پنهان‌سازی Payload در ADS:** ایجاد جریان‌هایی مانند `desktop.ini:payload.exe` یا `document.pdf:script.vbs` و سپس اجرای آن با `wmic` یا `rundll32`.

2. **تفکیک False Positive (Zone.Identifier):** مرورگرها هنگام دانلود فایل از اینترنت، به‌طور طبیعی یک جریان به نام `filename.ext:Zone.Identifier` ایجاد می‌کنند (که حاوی `ZoneId=3` و آدرس URL مبدأ دانلود است). این جریان عادی است و اتفاقاً برای تحلیلگران SOC جهت یافتن URL دانلود بدافزار بسیار مفید است!

## ۱۱. Event ID 23، 26، 27، 28 و 29: حذف و مسدودسازی فایل‌ها

* **Event ID 23 (`FileDelete`):** فایل حذف‌شده را ثبت می‌کند و **یک کپی از آن را در پوشه آرشیو Sysmon (`C:\Sysmon`) ذخیره می‌نماید** تا تحلیلگر بتواند فایل حذف‌شده توسط مهاجم را بازیابی کند.

* **Event ID 26 (`FileDeleteDetected`):** تنها رویداد حذف فایل را با هش آن ثبت می‌کند (بدون آرشیو کردن خود فایل).

* **Event ID 27 و 28 (`FileBlockExecutable` / `FileBlockShredding`):** قابلیت‌های پیشگیرانه Sysmon برای جلوگیری از ایجاد فایل اجرایی یا پاک‌سازی امن در مسیرهای حساس (مثلاً جلوگیری از ریختن باج‌افزار در پوشه اشتراکی یا جلوگیری از پاک کردن لاگ‌ها).

* **Event ID 29 (`FileExecutableDetected`):** ثبت ایجاد هر فایل اجرایی (PE) جدید برای پایش سبک‌تر نسبت به Event 11.

# بخش ۵: رویدادهای رجیستری (Registry Events)

## ۱۲. Event ID 12، 13 و 14: Registry Events (عملیات رجیستری)

**مفهوم فنی:**

* **Event ID 12:** ایجاد یا حذف کلید/مقدار رجیستری (`CreateKey` / `DeleteKey`).

* **Event ID 13:** تنظیم یا تغییر مقدار در رجیستری (`SetValue`) — **مهم‌ترین رویداد رجیستری در شکار تهدید**.

* **Event ID 14:** تغییر نام کلید یا مقدار (`RenameKey`).

* **فیلدهای حیاتی:** `EventType`، `Image` (پروسس تغییردهنده)، `TargetObject` (مسیر کامل کلید رجیستری)، `Details` (مقدار جدید ثبت‌شده).

* **نگاشت MITRE ATT&CK:** `T1547.001` (Registry Run Keys)، `T1546.012` (Image File Execution Options)، `T1562.001` (Disable or Modify Tools).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **ماندگاری (Persistence) در کلیدهای اجرای خودکار:**

   * تغییر در `...\CurrentVersion\Run` یا `...\CurrentVersion\RunOnce` به‌گونه‌ای که `Details` به یک اسکریپت (`powershell`، `mshta`) یا فایل در پوشه‌های غیرمعمول اشاره کند.

   * دستکاری مقادیر `Shell` یا `Userinit` در مسیر `...\Windows NT\CurrentVersion\Winlogon`.

2. **تزریق Debugger (IFEO):** ایجاد مقدار `Debugger` در مسیر `...\Image File Execution Options\<target.exe>` (مثلاً برای `sethc.exe` یا `utilman.exe` جهت ایجاد درپشتی در صفحه لاگین ویندوز).

3. **غیرفعال‌سازی ابزارهای امنیتی:** تغییر مقادیر در کلیدهای `...\Windows Defender\DisableAntiSpyware` یا دستکاری تنظیمات فایروال و UAC (`EnableLUA`).

# بخش ۶: رویدادهای پیشرفته و تکنیک‌های فرار (Advanced & Evasion Events)

## ۱۳. Event ID 9: RawAccessRead (خواندن خام از دیسک)

**مفهوم فنی:** زمانی ثبت می‌شود که یک پروسس از طریق دسترسی مستقیم به دیسک (`\\.\PhysicalDrive0` یا `\\.\C:`) اقدام به خواندن داده کند و لایه سیستم‌فایل ویندوز را دور بزند.

* **نگاشت MITRE ATT&CK:** `T1003.003` (OS Credential Dumping: NTDS)، `T1006` (Direct Volume Access).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

* خواندن خام دیسک روی Domain Controller توسط پروسس‌های غیرپشتیبان‌گیر برای استخراج فایل قفل‌شده `NTDS.dit` (پایگاه داده رمزهای عبور Active Directory).

* ابزارهای تخریب‌گر (Wiper) یا باج‌افزارهایی که قصد تخریب MBR/VBR دیسک را دارند.

## ۱۴. Event ID 17 و 18: PipeEvent (ایجاد و اتصال به Named Pipe)

**مفهوم فنی:** Named Pipe مکانیزمی برای ارتباط بین پروسس‌ها (IPC) به‌صورت محلی یا از طریق شبکه (پروتکل SMB) است.

* **Event ID 17 (`PipeCreated`):** ایجاد یک Pipe جدید.

* **Event ID 18 (`PipeConnected`):** اتصال یک پروسس به یک Pipe موجود.

* **فیلدهای حیاتی:** `Image`، `PipeName`.

* **نگاشت MITRE ATT&CK:** `T1570` (Lateral Tool Transfer)، `T1055` (Process Injection).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

1. **ابزارهای حرکت جانبی (Lateral Movement):** مشاهده نام‌های شناخته‌شده یا الگوی تصادفی مرتبط با ابزارهای حمله در فیلد `PipeName`:

   * `PsExec`: ایجاد Pipe با نام `\PSEXESVC` یا `\stdin` / `\stdout`.

   * `Cobalt Strike`: نام‌های پیش‌فرض یا الگوهایی مانند `\MSSE-*-server`، `\postex_*`، `\status_*`، `\msagent_*` (که برای ارتباط بین Beacon و پروسس‌های تزریق‌شده استفاده می‌شوند).

## ۱۵. Event ID 19، 20 و 21: WmiEvent (ماندگاری و اجرای از طریق WMI)

**مفهوم فنی:** ثبت اشتراک‌های دائمی WMI (WMI Event Subscriptions) که یکی از مخفی‌ترین روش‌های ماندگاری بدون فایل (Fileless Persistence) در ویندوز است:

* **Event ID 19:** `WmiEventFilter` (شرط اجرا — مثلاً ۵ دقیقه پس از بالا آمدن سیستم).

* **Event ID 20:** `WmiEventConsumer` (عملی که انجام می‌شود — مثلاً اجرای یک اسکریپت VBS یا دستور خط فرمان).

* **Event ID 21:** `WmiEventConsumerToFilter` (اتصال شرط به عمل).

* **نگاشت MITRE ATT&CK:** `T1546.003` (Event Triggered Execution: Windows Management Instrumentation Event Subscription).

### نشانه‌های فعالیت مخرب (Detection Artifacts):

* ایجاد هرگونه `CommandLineEventConsumer` یا `ActiveScriptEventConsumer` جدید؛ زیرا در محیط‌های سازمانی بسیار نادر است و اغلب نشانه قطعی ماندگاری مهاجم است.

## ۱۶. Event ID 4، 16، 24 و 255: وضعیت سرویس، کلیپ‌بورد و خطاها

* **Event ID 4 (`Sysmon Service State Changed`) و 16 (`ServiceConfigurationChange`):** تغییر وضعیت سرویس Sysmon (مثلاً `Stopped`) یا جایگزینی پیکربندی آن با یک فایل خالی توسط مهاجم برای کور کردن دید تیم SOC (`T1562.001`).

* **Event ID 24 (`ClipboardChange`):** تغییر محتوای کلیپ‌بورد؛ برای تشخیص بدافزارهای **Clipper** (که آدرس کیف پول رمزارز کپی‌شده در کلیپ‌بورد را با آدرس مهاجم جایگزین می‌کنند) یا سرقت اطلاعات کپی‌شده (`T1115`) کاربرد دارد.

* **Event ID 255 (`Error`):** ثبت خطاهای داخلی سرویس Sysmon (مثلاً سرریز بافر یا خطای سینتکس در Rules) که ممکن است نشان‌دهنده دستکاری یا اختلال در ثبت لاگ باشد.

# بخش ۷: ماتریس همبستگی سناریوهای حمله در Sysmon

این جدول نشان می‌دهد چگونه ترکیب چند Event ID در Sysmon، یک زنجیره حمله کامل را برای تحلیلگر SOC آشکار می‌کند:

| سناریوی حمله | گام ۱: اجرای اولیه | گام ۲: فعالیت میانی / تزریق | گام ۳: ارتباط شبکه / ماندگاری | 
| ----- | ----- | ----- | ----- | 
| **فیشینگ با ماکرو (Office Macro)** | **Event 1:** `WINWORD.EXE` ← `powershell.exe -enc ...` | **Event 11:** ساخت فایل `.dll` یا `.exe` در `%AppData%` | **Event 22 & 3:** کوئری DNS به دامنه C2 و اتصال خروجی `powershell.exe` به IP خارجی | 
| **سرقت اعتبارنامه (Credential Dumping)** | **Event 1:** اجرای `rundll32.exe comsvcs.dll, MiniDump` یا ابزار مشکوک | **Event 10:** دسترسی `GrantedAccess: 0x1010` به `lsass.exe` | **Event 11 & 23:** ساخت فایل `.dmp` در `\Temp\` و حذف سریع آن پس از انتقال | 
| **حرکت جانبی با PsExec** | **Event 3 (مقصد):** اتصال ورودی روی پورت `445` (SMB) | **Event 17 & 18:** ساخت Pipe `\PSEXESVC` و اجرای باینری سرویس | **Event 1:** `services.exe` ← `PSEXESVC.exe` ← `cmd.exe` با دسترسی `SYSTEM` | 
| **تزریق Cobalt Strike Beacon** | **Event 1:** اجرای پروسس اولیه یا بارگذاری DLL (Event 7) | **Event 8 / 10:** تزریق Thread در `rundll32.exe` (`StartModule` خالی) | **Event 17:** ایجاد Pipe `\MSSE-*-server` + **Event 3:** Beaconing منظم روی `443` | 
| **ماندگاری بدون فایل (Fileless WMI)** | **Event 1:** اجرای `wmic.exe` یا اسکریپت PowerShell | **Event 19, 20, 21:** ثبت `WmiEventFilter` و `CommandLineEventConsumer` | **Event 1 (پس از Reboot):** اجرای Payload توسط پروسس `scrcons.exe` | 
