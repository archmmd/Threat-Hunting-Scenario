# Sysmon Event ID Deep Dive — SOC T1/T2 & Threat Hunting

> **هدف این راهنما:** یادگیری مفهومی Sysmon؛ نه حفظ‌کردن شماره Eventها. برای هر رویداد باید بتوانی توضیح بدهی ویندوز چه عملی انجام داده، چه شواهدی ثبت شده، چه چیزی مشکوک است و برای نتیجه‌گیری چه داده‌های دیگری لازم داری.
>
> سطح مخاطب: SOC Analyst T1/T2، Incident Responder و Threat Hunter  
> زبان: فارسی | اصطلاحات فنی: English

---

## فهرست مطالب

- [1. Sysmon چیست و چه چیزی ثبت می‌کند؟](#1-sysmon-چیست-و-چه-چیزی-ثبت-میکند)
- [2. قبل از تحلیل Eventها این مفاهیم را بدان](#2-قبل-از-تحلیل-eventها-این-مفاهیم-را-بدان)
- [3. مرجع سریع تمام Event IDها](#3-مرجع-سریع-تمام-event-idها)
- [4. توضیح عمیق Event IDها](#4-توضیح-عمیق-event-idها)
- [5. همبستگی Eventها و بازسازی حمله](#5-همبستگی-eventها-و-بازسازی-حمله)
- [6. نمونه SPL برای Splunk](#6-نمونه-spl-برای-splunk)
- [7. روش تحلیل یک Alert در SOC](#7-روش-تحلیل-یک-alert-در-soc)
- [8. نکات مهم مصاحبه SOC T2](#8-نکات-مهم-مصاحبه-soc-t2)
- [9. پیکربندی، محدودیت‌ها و منابع](#9-پیکربندی-محدودیتها-و-منابع)

---

## 1. Sysmon چیست و چه چیزی ثبت می‌کند؟

**Sysmon (System Monitor)** یکی از ابزارهای مجموعه Microsoft Sysinternals است. Sysmon به‌صورت سرویس ویندوز و درایور فعالیت می‌کند و رخدادهای جزئی و ارزشمندی از رفتار سیستم‌عامل را در Windows Event Log ثبت می‌کند؛ برای مثال:

- چه Processی اجرا شد و Parent آن چه بود؟
- کدام Process به کدام Process دسترسی پیدا کرد؟
- کدام Process به شبکه متصل شد؟
- چه فایل یا کلید رجیستری ایجاد یا تغییر کرد؟
- چه Driver یا DLLای بارگذاری شد؟
- آیا WMI Subscription یا Named Pipe ایجاد شد؟

مسیر اصلی لاگ:

`Applications and Services Logs → Microsoft → Windows → Sysmon → Operational`

نام کانال در بسیاری از ابزارهای جمع‌آوری:

`Microsoft-Windows-Sysmon/Operational`

### Sysmon با SIEM یا EDR چه تفاوتی دارد؟

| ابزار | نقش |
|---|---|
| Sysmon | تولید Telemetry جزئی از رفتار ویندوز |
| Windows Event Log | بستر استاندارد ثبت و نگهداری Eventها |
| SIEM مثل Splunk | جمع‌آوری، جست‌وجو، همبستگی و Alerting روی داده‌ها |
| EDR | مشاهده رفتار Endpoint و معمولاً قابلیت‌های تشخیص و پاسخ؛ بسته به محصول |
| Sigma | قالب عمومی و قابل‌انتقال برای توصیف Detection Rule |

Sysmon به‌تنهایی یک EDR کامل یا موتور تشخیص قطعی بدافزار نیست. Sysmon عمدتاً **شواهد رفتاری** تولید می‌کند. تحلیلگر یا Detection Rule باید این شواهد را با Context ترکیب کند.

### اصل طلایی

**Sysmon Event مساوی حمله نیست.**  
برای مثال Event ID 10 فقط می‌گوید یک Process به Process دیگری دسترسی گرفته است؛ این رفتار می‌تواند مربوط به Debugger، آنتی‌ویروس یا ابزار مدیریت سیستم باشد. زمانی مشکوک می‌شود که Target، سطح دسترسی، Source Process، زمان، کاربر و سایر شواهد با سناریوی مخرب هم‌خوانی داشته باشند.

---

## 2. قبل از تحلیل Eventها این مفاهیم را بدان

### 2.1 Process و Thread

- **Process:** نمونه‌ای در حال اجرای یک برنامه، با فضای آدرس حافظه و منابع اختصاصی.
- **Thread:** واحد اجرایی داخل یک Process. یک Process می‌تواند چند Thread داشته باشد.
- **Parent Process:** پردازشی که ایجاد Process جدید را آغاز کرده است.
- **Process Tree:** نمایش رابطه والد و فرزند Processها در طول زمان.

مثال:

`WINWORD.EXE → powershell.exe → rundll32.exe`

این زنجیره به‌تنهایی اثبات حمله نیست؛ اما اجرای PowerShell توسط Word، به‌خصوص همراه با Command Line مبهم‌سازی‌شده، نیازمند بررسی جدی است.

### 2.2 شناسه‌های مهم

| فیلد | معنی | کاربرد تحلیلی |
|---|---|---|
| `ProcessId` / `ProcessID` | شناسه عددی Process در ویندوز | برای اتصال رخدادهای نزدیک به هم؛ ممکن است بعداً دوباره استفاده شود |
| `ProcessGuid` | شناسه یکتای Process در Sysmon | بهترین کلید برای همبستگی رویدادهای همان Process |
| `ParentProcessGuid` | GUID پردازش والد | بازسازی Process Tree |
| `Image` | مسیر فایل اجرایی Process | شناسایی برنامه و محل اجرای آن |
| `CommandLine` | آرگومان‌های اجرای Process | فهمیدن کاری که Process انجام داده |
| `User` | حساب اجراکننده | تشخیص زمینه دسترسی و هویت |
| `LogonGuid` / `LogonId` | زمینه نشست ورود، در صورت ثبت | ارتباط رخدادها با نشست کاربر |
| `Hashes` | هش فایل با الگوریتم‌های فعال | Pivot به Threat Intelligence و تحلیل فایل |
| `UtcTime` | زمان UTC رویداد | ساخت Timeline؛ آن را با Timezone محلی اشتباه نگیر |

**نکته مصاحبه:** PID ممکن است Reuse شود؛ برای Correlation طولانی‌تر از ProcessGuid استفاده کن. ProcessGuid را با شناسه کاربر یا LogonId اشتباه نگیر.

### 2.3 فیلدهای شبکه

- `Protocol`: پروتکل مشاهده‌شده، مانند TCP یا UDP.
- `SourceIp` و `SourcePort`: مبدأ اتصال از دید Event.
- `DestinationIp` و `DestinationPort`: مقصد اتصال.
- `DestinationHostname`: نام میزبان مقصد، اگر قابل تعیین باشد.
- `Initiated`: نشان می‌دهد اتصال از دید Process ثبت‌شده آغاز شده یا نه؛ آن را بدون توجه به جهت و معنای Event به‌عنوان «خروجی/ورودی قطعی» تفسیر نکن.
- `ProcessGuid`: برای اتصال رخداد شبکه به Process سازنده.

### 2.4 تنظیمات و Visibility

Sysmon بر اساس Configuration XML تعیین می‌کند چه Eventهایی ثبت شوند. بنابراین:

- نبودن یک Event الزاماً به معنی رخ ندادن فعالیت نیست.
- ممکن است Event موردنظر در Configuration فعال نشده باشد.
- ممکن است Rule آن را Exclude کرده باشد.
- ممکن است Agent یا Forwarder لاگ را جمع‌آوری نکرده باشد.
- بعضی Eventها به‌صورت پیش‌فرض فعال نیستند یا حجم بالایی تولید می‌کنند؛ به‌خصوص Event ID 3 و 7.
- Event ID 4 و 16 رویدادهای وضعیت سرویس و تغییر Configuration هستند و در جدول فیلترهای Event مانند بسیاری از رویدادهای دیگر قرار نمی‌گیرند.

همیشه قبل از نتیجه‌گیری درباره نبود شواهد، وضعیت نصب، نسخه، Configuration، سلامت سرویس و مسیر جمع‌آوری را بررسی کن.

---

## 3. مرجع سریع تمام Event IDها

| ID | نام Event | چه چیزی را ثبت می‌کند؟ | کاربرد رایج در SOC |
|---:|---|---|---|
| 1 | Process Create | ایجاد Process جدید | Process Tree، اجرای LOLBin، Command Line |
| 2 | File Creation Time Changed | تغییر زمان ایجاد فایل | Timestomping و ضد جرم‌یابی |
| 3 | Network Connection | اتصال شبکه منتسب به Process | C2، ارتباط غیرعادی و Lateral Movement |
| 4 | Sysmon Service State Changed | تغییر وضعیت سرویس Sysmon | تشخیص توقف یا اختلال Telemetry |
| 5 | Process Terminated | خاتمه Process | Timeline و مدت اجرای Process |
| 6 | Driver Loaded | بارگذاری Driver | Driver ناشناس، BYOVD و تهدید Kernel |
| 7 | Image Loaded | بارگذاری DLL یا Image در Process | DLL Side-Loading و Module مشکوک |
| 8 | CreateRemoteThread | ایجاد Thread در Process دیگر | Process Injection |
| 9 | RawAccessRead | خواندن خام از Volume یا Disk | دسترسی مستقیم به دیسک و NTDS |
| 10 | ProcessAccess | باز کردن Handle به Process دیگر | LSASS Access و Injection |
| 11 | FileCreate | ایجاد یا بازنویسی فایل | Dropper، Webshell و Persistence |
| 12 | Registry Object Create/Delete | ایجاد یا حذف Registry Key/Object | تغییرات رجیستری |
| 13 | Registry Value Set | تنظیم مقدار Registry | Run Key، تغییر تنظیمات امنیتی |
| 14 | Registry Key/Value Rename | تغییر نام Registry Key/Value | تغییرات و دستکاری رجیستری |
| 15 | FileCreateStreamHash | ایجاد Alternate Data Stream | ADS و بررسی منشأ دانلود |
| 16 | Sysmon Configuration Change | تغییر Configuration فعال Sysmon | تشخیص تغییر دیدپذیری |
| 17 | Pipe Created | ایجاد Named Pipe | IPC و ابزارهای حرکت جانبی |
| 18 | Pipe Connected | اتصال به Named Pipe | ارتباط بین Processها |
| 19 | WMI Filter Activity | ایجاد WMI Event Filter | WMI Persistence |
| 20 | WMI Consumer Activity | ایجاد WMI Event Consumer | اجرای دستورات از طریق WMI |
| 21 | WMI Consumer-to-Filter | اتصال Filter به Consumer | تکمیل WMI Subscription |
| 22 | DNS Query | درخواست DNS توسط Process | DGA، DNS Tunneling و C2 |
| 23 | File Delete Archived | حذف فایل همراه با آرشیو فایل | بازیابی و بررسی فایل حذف‌شده |
| 24 | Clipboard Change | تغییر محتوای Clipboard | Clip­per و سرقت Clipboard |
| 25 | Process Tampering | تشخیص دستکاری Image یک Process | Hollowing و تکنیک‌های مشابه |
| 26 | File Delete Detected | ثبت حذف فایل بدون آرشیو آن | حذف آثار و فعالیت فایل |
| 27 | File Block Executable | شناسایی و Block ایجاد فایل PE | جلوگیری و ثبت ایجاد فایل اجرایی |
| 28 | File Block Shredding | شناسایی و Block رفتار File Shredding | جلوگیری از پاک‌سازی امن فایل |
| 29 | File Executable Detected | شناسایی ایجاد فایل اجرایی PE | کشف فایل اجرایی جدید |
| 255 | Error | خطای داخلی Sysmon | سلامت و کیفیت Telemetry |

> Event IDهای 27 تا 29 در نسخه‌های جدیدتر Sysmon اضافه شده‌اند. قابلیت و جزئیات دقیق را با نسخه نصب‌شده و مستندات همان نسخه تطبیق بده. این فهرست را به‌عنوان فهرست Eventهای شناخته‌شده نسخه‌های جدید در نظر بگیر، نه تضمین یکسان بودن قابلیت‌ها در همه نسخه‌ها.

---

## 4. توضیح عمیق Event IDها

## Event ID 1 — Process Create

**چه اتفاقی می‌افتد؟**  
هر زمان ویندوز Process جدیدی ایجاد کند، Sysmon می‌تواند جزئیات آن را ثبت کند. این Event نقطه شروع اصلی برای فهمیدن این است که یک برنامه چگونه و توسط چه چیزی اجرا شده است.

**مثال عادی:** کاربر روی Notepad کلیک می‌کند و `explorer.exe` پردازش `notepad.exe` را ایجاد می‌کند.

**مثال مشکوک:** یک فایل Word باعث اجرای PowerShell با Command Line حاوی EncodedCommand می‌شود.

**فیلدهای مهم:**
- `Image`: مسیر Process اجراشده.
- `CommandLine`: دستور و آرگومان‌های اجرا.
- `ParentImage` و `ParentCommandLine`: والد و دستور والد.
- `ProcessGuid` و `ParentProcessGuid`: اتصال دقیق به رخدادهای Process.
- `User`: حساب اجراکننده.
- `IntegrityLevel`: سطح Integrity مانند Medium یا High.
- `Hashes`: هش فایل، بر اساس الگوریتم‌های فعال.
- `OriginalFileName`: نام اصلی درج‌شده در اطلاعات Version فایل؛ قابل جعل است و به‌تنهایی معیار اعتماد نیست.
- `CurrentDirectory`: مسیر کاری Process.

**Detection Artifacts:**
1. Office مثل `WINWORD.EXE` یا `EXCEL.EXE` که Shell یا Script Interpreter اجرا می‌کند.
2. Web Server مثل `w3wp.exe` که `cmd.exe`، `powershell.exe` یا ابزارهای Discovery را اجرا می‌کند.
3. اجرای فایل اجرایی از مسیرهای قابل‌نوشتن کاربر مانند Temp، AppData یا Public.
4. PowerShell با `-EncodedCommand`، `-WindowStyle Hidden` یا الگوهای دانلود و اجرای محتوا.
5. استفاده غیرمنتظره از LOLBins مانند `rundll32.exe`، `regsvr32.exe`، `mshta.exe` و `certutil.exe`.
6. نام Process معتبر به نظر می‌رسد اما مسیر، امضا، Hash یا OriginalFileName با انتظار سازمان سازگار نیست.

**False Positive / نکته تحلیل:** ابزارهای مدیریت، نصب‌کننده‌ها، اسکریپت‌های IT و نرم‌افزارهای سازمانی ممکن است همین رفتارها را داشته باشند. Parent-Child غیرمعمول یک نقطه شروع برای بررسی است، نه اثبات Webshell یا Malware.

**Pivot پیشنهادی:** با `ProcessGuid` به Event 3، 5، 7، 10 و 11 برو؛ با `ParentProcessGuid` والد را پیدا کن؛ سپس Hash و CommandLine را بررسی کن.

**ATT&CK مرتبط:** T1059، T1036، T1218، T1204 (بسته به رفتار واقعی).

---

## Event ID 2 — File Creation Time Changed

**چه اتفاقی می‌افتد؟**  
یک Process زمان Creation یک فایل را به‌صورت صریح تغییر می‌دهد. مهاجم ممکن است زمان فایل را طوری دستکاری کند که فایل مخرب قدیمی‌تر یا هم‌زمان با فایل‌های معتبر سیستم به نظر برسد. این رفتار Timestomping نام دارد.

**مثال عادی:** برخی ابزارهای کپی، بازیابی، همگام‌سازی یا نصب نرم‌افزار ممکن است زمان فایل را حفظ یا تنظیم کنند.

**مثال مشکوک:** یک Process ناشناس در مسیر Temp زمان Creation یک فایل اجرایی تازه‌ساخته‌شده را به تاریخی قدیمی تغییر می‌دهد.

**فیلدهای مهم:** `Image`، `TargetFilename`، `CreationUtcTime` و `PreviousCreationUtcTime`.

**Detection Artifacts:**
- تغییر زمان فایل‌های EXE/DLL در مسیرهای حساس یا غیرمعمول.
- Process تغییردهنده ناشناس یا بدون امضای معتبر.
- تغییر زمان بلافاصله پس از دانلود یا ایجاد فایل.
- ناهماهنگی Creation Time با زمان ثبت‌شده در FileCreate یا سایر شواهد.

**False Positive:** ابزارهای Backup، Migration، Installer و Sync می‌توانند Timestamp را تغییر دهند.

**Pivot:** Event 11 برای ایجاد فایل، Event 1 برای Process انجام‌دهنده و شواهد فایل‌سیستم/EDR برای مقایسه زمان‌ها.

**ATT&CK:** T1070.006 — Timestomp.

---

## Event ID 3 — Network Connection

**چه اتفاقی می‌افتد؟**  
اتصال TCP/UDP منتسب به یک Process را ثبت می‌کند. در نتیجه می‌توان فهمید کدام برنامه با کدام IP و Port ارتباط داشته است.

**مثال عادی:** `chrome.exe` به سرور وب سازمان یا یک سایت عمومی روی 443 متصل می‌شود.

**مثال مشکوک:** `rundll32.exe` از یک Workstation به IP خارجی ناشناخته روی Port غیرمنتظره متصل می‌شود.

**فیلدهای مهم:** `Image`، `ProcessGuid`، `User`، `Protocol`، `Initiated`، `SourceIp`، `SourcePort`، `DestinationIp`، `DestinationHostname` و `DestinationPort`.

**Detection Artifacts:**
- ارتباط Processهایی که معمولاً نباید شبکه داشته باشند.
- اتصال مستقیم به IP بدون الگوی معمول DNS یا Proxy.
- اتصال Workstation به Workstation دیگر روی SMB 445، RDP 3389، WinRM 5985/5986 یا RPC 135.
- ارتباط دوره‌ای و تکرارشونده به مقصد ثابت (Beaconing).
- Process اسکریپتی یا LOLBin که به مقصد ناشناخته وصل می‌شود.

**False Positive:** Agentهای به‌روزرسانی، نرم‌افزارهای مانیتورینگ، ابزارهای مدیریت و برنامه‌های داخلی می‌توانند ارتباط شبکه‌ای داشته باشند. پورت به‌تنهایی تعیین‌کننده نیست.

**نکته مهم:** Event 3 در بسیاری از Configurationها به‌صورت پیش‌فرض فعال نیست و می‌تواند حجم زیادی تولید کند. نبود Event 3 به معنی نبود ارتباط شبکه نیست.

**Pivot:** با ProcessGuid به Event 1؛ با Destination IP به Firewall/Proxy/DNS؛ با Source/Destination به سایر Endpointها.

**ATT&CK:** T1071، T1095، T1021 و T1572، فقط در صورت انطباق رفتار.

---

## Event ID 4 — Sysmon Service State Changed

**چه اتفاقی می‌افتد؟**  
تغییر وضعیت سرویس Sysmon، مانند شروع یا توقف آن، ثبت می‌شود.

**مثال عادی:** سیستم Restart می‌شود و سرویس Sysmon دوباره Start می‌شود.

**مثال مشکوک:** سرویس Sysmon خارج از پنجره Maintenance متوقف می‌شود و هم‌زمان فعالیت مشکوک دیگری روی Endpoint مشاهده می‌شود.

**فیلدهای مهم:** وضعیت سرویس و جزئیات زمانی Event؛ نام فیلدها را از XML همان Event بررسی کن.

**Detection Artifacts:**
- Stop شدن سرویس در زمان غیرعادی.
- توقف سرویس توسط حساب یا Process غیرمنتظره.
- هم‌زمانی با حذف Log، تغییر Configuration یا غیرفعال‌سازی سایر ابزارهای امنیتی.

**False Positive:** Restart، Update، نصب نسخه جدید یا عملیات مجاز IT.

**Pivot:** Windows Service Control Manager، Eventهای 1 و 16، لاگ EDR و Change Ticket.

**نکته:** Event 4 وضعیت سرویس را گزارش می‌کند؛ برای نسبت دادن توقف به یک عامل مشخص، شواهد تکمیلی لازم است.

**ATT&CK:** می‌تواند در بررسی T1562.001 (Impair Defenses: Disable or Modify Tools) مفید باشد.

---

## Event ID 5 — Process Terminated

**چه اتفاقی می‌افتد؟**  
خاتمه یک Process و زمان پایان آن را ثبت می‌کند.

**مثال عادی:** کاربر Notepad را می‌بندد.

**مثال مشکوک:** یک Process امنیتی یا ابزار تشخیصی به‌صورت غیرمنتظره خاتمه پیدا می‌کند؛ یا یک Process کوتاه‌عمر مشکوک پس از اجرای فرمان خاص پایان می‌یابد.

**فیلدهای مهم:** `UtcTime`، `ProcessGuid` و `ProcessId`؛ بسته به نسخه/Schema ممکن است جزئیات دیگری نیز وجود داشته باشد.

**کاربرد SOC:**
- تکمیل Timeline اجرای Process.
- محاسبه تقریبی طول عمر Process با تطبیق Event 1 و 5.
- بررسی اجرای کوتاه‌مدت ابزارهای Discovery یا Dump.
- بررسی توقف Processهای امنیتی.

**False Positive:** Processهای کوتاه‌عمر در ویندوز و برنامه‌های عادی بسیار رایج‌اند. کوتاه بودن عمر Process به‌تنهایی شاخص مخرب بودن نیست.

**Pivot:** Event 1 با همان ProcessGuid و رخدادهای شبکه، فایل و Process Access در طول عمر Process.

---

## Event ID 6 — Driver Loaded

**چه اتفاقی می‌افتد؟**  
بارگذاری Driver در سطح Kernel ثبت می‌شود. Driverها دسترسی سطح پایین‌تری نسبت به برنامه‌های معمولی دارند؛ بنابراین Driver ناشناس یا آسیب‌پذیر می‌تواند ریسک جدی ایجاد کند.

**مثال عادی:** Driver امضاشده کارت شبکه یا ابزار سخت‌افزاری معتبر بارگذاری می‌شود.

**مثال مشکوک:** Driver قدیمی و آسیب‌پذیر از مسیر موقت بارگذاری می‌شود و پس از آن Processهای امنیتی دچار اختلال می‌شوند.

**فیلدهای مهم:** `ImageLoaded`، `Hashes`، `Signed`، `Signature`، `SignatureStatus` و در صورت وجود اطلاعات Process/زمان.

**Detection Artifacts:**
- Driver از مسیرهای User-writable یا غیرمعمول.
- امضای نامعتبر، ناشناخته یا عدم تطابق Hash با نسخه مورد انتظار.
- Driver شناخته‌شده آسیب‌پذیر (Vulnerable Driver).
- بارگذاری Driver در نزدیکی زمان توقف EDR یا فعالیت Kernel مشکوک.

**False Positive:** Driverهای سخت‌افزار، VPN، آنتی‌ویروس، EDR و ابزارهای مجازی‌سازی ممکن است مشروع باشند.

**روش تحلیل:** نام و Hash را با فهرست‌های معتبر Driverهای آسیب‌پذیر، امضای دیجیتال، Vendor، زمان ایجاد فایل و Change Management تطبیق بده.

**ATT&CK:** T1547.006 (Kernel Modules and Extensions) و در برخی سناریوها T1068.

---

## Event ID 7 — Image Loaded

**چه اتفاقی می‌افتد؟**  
بارگذاری یک Image مانند DLL در فضای یک Process را ثبت می‌کند. برنامه‌ها برای استفاده از قابلیت‌های مختلف، کتابخانه‌های DLL را بارگذاری می‌کنند.

**مثال عادی:** یک برنامه هنگام اجرا DLLهای ویندوز را از System32 بارگذاری می‌کند.

**مثال مشکوک:** یک برنامه معتبر DLL بدون امضا را از پوشه‌ای قابل‌نوشتن توسط کاربر بارگذاری می‌کند؛ این می‌تواند با DLL Side-Loading یا DLL Search Order Hijacking سازگار باشد.

**فیلدهای مهم:** `Image` (Process بارگذاری‌کننده)، `ImageLoaded` (فایل بارگذاری‌شده)، `Hashes`، `Signed`، `Signature`، `SignatureStatus` و `ProcessGuid`.

**Detection Artifacts:**
- DLL از AppData، Temp، Downloads یا پوشه برنامه غیرمنتظره.
- DLL بدون امضا یا با امضای نامعتبر در Process معتبر.
- DLL هم‌نام با DLL سیستمی اما در مسیر متفاوت.
- بارگذاری DLL نادر توسط Process حساس یا غیرمرتبط.
- اختلاف Hash با نسخه سالم و شناخته‌شده.

**False Positive:** بسیاری از برنامه‌ها DLLهای ثالث و بدون امضای معتبر بارگذاری می‌کنند. نبود امضا به‌تنهایی نشانه بدافزار نیست.

**نکته:** Event 7 می‌تواند بسیار حجیم باشد و در برخی Configurationها پیش‌فرض فعال نیست. بهتر است بر اساس Processها و مسیرهای مهم فیلتر شود.

**Pivot:** Event 1 برای زمان و CommandLine؛ Event 11 برای زمان ایجاد DLL؛ امضای فایل و تحلیل Hash.

**ATT&CK:** T1574.001، T1574.002 و سایر زیرتکنیک‌های T1574 در صورت تطبیق شواهد.

---

## Event ID 8 — CreateRemoteThread

**چه اتفاقی می‌افتد؟**  
یک Process تلاش می‌کند Thread جدیدی را در فضای آدرس Process دیگری ایجاد کند. این رفتار یکی از روش‌های شناخته‌شده برای Process Injection است.

**مثال عادی:** بعضی ابزارهای Debugging، Accessibility یا Security ممکن است با Processهای دیگر تعامل داشته باشند.

**مثال مشکوک:** Process ناشناس Thread جدیدی در Process معتبر و حساس ایجاد می‌کند.

**فیلدهای مهم:**
- `SourceImage`: Process آغازکننده.
- `TargetImage`: Process هدف.
- `SourceProcessGuid` و `TargetProcessGuid`: شناسه‌های دو طرف، در صورت ثبت.
- `NewThreadId`: شناسه Thread جدید.
- `StartAddress`: آدرس شروع Thread.
- `StartModule` و `StartFunction`: ماژول/تابع مرتبط، اگر قابل شناسایی باشند.

**Detection Artifacts:**
- Source ناشناس و Target حساس مثل explorer.exe یا svchost.exe.
- StartModule خالی یا آدرس شروع غیرمنتظره.
- زنجیره‌ای از Process Create و ProcessAccess پیش از این Event.
- ارتباط با DLL یا Payload تازه‌ساخته‌شده.

**False Positive:** EDR، آنتی‌ویروس، Debugger و ابزارهای دسترسی‌پذیری می‌توانند رفتارهای مشابه داشته باشند.

**نکته:** Event 8 همه روش‌های Injection را پوشش نمی‌دهد. نبود Event 8، Process Injection را رد نمی‌کند.

**ATT&CK:** T1055 و زیرتکنیک متناسب با روش واقعی.

---

## Event ID 9 — RawAccessRead

**چه اتفاقی می‌افتد؟**  
خواندن مستقیم و خام از Volume یا Disk را ثبت می‌کند؛ یعنی Process به‌جای خواندن یک فایل معمولی از طریق مسیر استاندارد File System، مستقیماً به داده‌های خام ذخیره‌سازی دسترسی پیدا می‌کند.

**مثال عادی:** برخی ابزارهای Backup، Forensics، Disk Imaging یا مدیریت دیسک.

**مثال مشکوک:** Process ناشناس روی Domain Controller به‌صورت مستقیم Volume را می‌خواند و هم‌زمان شواهد دیگری از تلاش برای دسترسی به دیتابیس Active Directory وجود دارد.

**فیلدهای مهم:** `Image`، `Device` و زمان رخداد.

**Detection Artifacts:**
- دسترسی Process غیرمرتبط به Deviceهای دیسک.
- اجرای ابزار ناشناس روی Domain Controller.
- هم‌زمانی با دسترسی به NTDS یا عملیات Credential Dumping.
- اجرای Process از مسیر غیرمعمول.

**False Positive:** نرم‌افزارهای Backup، بازیابی، رمزگذاری و Forensics.

**نکته:** Event 9 به‌تنهایی اثبات استخراج NTDS.dit نیست؛ برای چنین نتیجه‌ای باید شواهد فایل، دسترسی، Process و فعالیت Domain Controller را بررسی کرد.

**ATT&CK:** T1006 (Direct Volume Access)؛ ارتباط با T1003.003 تنها وقتی شواهد استخراج NTDS وجود داشته باشد.

---

## Event ID 10 — ProcessAccess

**چه اتفاقی می‌افتد؟**  
یک Process به Process دیگری Handle باز می‌کند. این دسترسی ممکن است برای Query کردن اطلاعات، خواندن حافظه، نوشتن در حافظه یا عملیات دیگر باشد.

**مثال عادی:** آنتی‌ویروس یا ابزار مدیریت سیستم Processها را برای بررسی وضعیتشان باز می‌کند.

**مثال مشکوک:** Process ناشناس تلاش می‌کند به حافظه `lsass.exe` دسترسی خواندن بگیرد.

**فیلدهای مهم:**
- `SourceImage`: Process درخواست‌دهنده.
- `TargetImage`: Process هدف.
- `SourceProcessGuid` و `TargetProcessGuid`.
- `GrantedAccess`: بیت‌ماسک دسترسی اعطاشده.
- `CallTrace`: زنجیره فراخوانی مرتبط، اگر موجود باشد.

**Detection Artifacts:**
- Target برابر LSASS و Source ناشناس یا غیرمنتظره.
- GrantedAccess شامل دسترسی‌های حساس مانند VM_READ یا VM_WRITE.
- Source در مسیر قابل‌نوشتن کاربر یا فاقد اعتبار.
- CallTrace غیرمعمول یا ناقص؛ این مورد به‌تنهایی اثبات Shellcode نیست.
- هم‌زمانی با ایجاد فایل Dump یا اجرای ابزارهای شناخته‌شده Dump.

**درباره GrantedAccess:** مقادیر رایج مانند `0x1010` یا `0x1fffff` ممکن است در برخی سناریوها مهم باشند، اما هیچ مقدار منفردی را بدون Decode بیت‌ها، نسخه ویندوز، Target و رفتار Process حکم قطعی تلقی نکن. دسترسی واقعی را از روی Mask و Context تحلیل کن.

**False Positive:** EDR، AV، ابزارهای مدیریت، Debugger و ابزارهای مجاز پاسخ‌گویی به رخداد.

**Pivot:** Event 1 برای Source، Event 11 برای فایل Dump، Event 8 برای Thread Injection و Eventهای 1/5 برای Timeline.

**ATT&CK:** T1003.001 (LSASS Memory) و T1055.

---

## Event ID 11 — FileCreate

**چه اتفاقی می‌افتد؟**  
ایجاد فایل جدید یا بازنویسی فایل موجود را ثبت می‌کند.

**مثال عادی:** مرورگر فایلی را در Downloads ذخیره می‌کند.

**مثال مشکوک:** `w3wp.exe` فایلی با پسوند ASPX در Web Root ایجاد می‌کند یا Word یک فایل EXE در Temp می‌سازد.

**فیلدهای مهم:** `Image`، `TargetFilename`، `ProcessGuid` و `UtcTime`.

**Detection Artifacts:**
- فایل اجرایی در Temp، AppData، Public یا مسیرهای Startup.
- ایجاد فایل اسکریپت در Web Root.
- ایجاد فایل توسط Process غیرمنتظره؛ مانند Web Server یا Office.
- چند فایل با پسوندهای اجرایی در فاصله زمانی کوتاه.
- ایجاد فایل و سپس اجرای همان فایل در Event 1.

**False Positive:** نصب نرم‌افزار، Update، استخراج Archive و Cache برنامه‌ها.

**Pivot:** Event 1 سازنده فایل، Event 2 تغییر Timestamp، Event 15 ADS، Event 29 فایل PE و Event 23/26 حذف فایل.

**ATT&CK:** T1105، T1505.003، T1547.001، بسته به مسیر و نوع فایل.

---

## Event ID 12 — Registry Object Create/Delete

**چه اتفاقی می‌افتد؟**  
ایجاد یا حذف Registry Key یا Object را ثبت می‌کند.

**مثال عادی:** نصب‌کننده نرم‌افزار یک Key جدید برای تنظیمات برنامه می‌سازد.

**مثال مشکوک:** Process ناشناس Key مرتبط با IFEO یا مسیرهای اجرای خودکار را ایجاد می‌کند.

**فیلدهای مهم:** `EventType`، `Image`، `ProcessGuid` و `TargetObject`.

**Detection Artifacts:**
- ایجاد Key در مسیرهای Persistence.
- حذف Keyهای امنیتی یا تنظیمات دفاعی.
- تغییرات رجیستری توسط Process غیرمنتظره.
- ایجاد Key بلافاصله پس از اجرای اسکریپت مشکوک.

**False Positive:** Installerها، Updateها، Group Policy و نرم‌افزارهای سازمانی.

**نکته:** Event 12 درباره ایجاد/حذف Object است؛ برای دانستن مقدار تنظیم‌شده معمولاً Event 13 را هم بررسی کن.

**ATT&CK:** T1112، T1547 و T1562.001، با توجه به Key و هدف تغییر.

---

## Event ID 13 — Registry Value Set

**چه اتفاقی می‌افتد؟**  
ثبت می‌کند که یک Process مقدار یک Registry Value را تنظیم یا تغییر داده است.

**مثال عادی:** برنامه مقدار تنظیمات خود را در HKCU ذخیره می‌کند.

**مثال مشکوک:** Process ناشناس مقدار Run Key را طوری تغییر می‌دهد که هنگام Logon یک Script اجرا شود.

**فیلدهای مهم:** `Image`، `TargetObject`، `Details`، `EventType` و `ProcessGuid`.

**Detection Artifacts:**
- تغییر در مسیرهای `...CurrentVersion\Run` و `RunOnce`.
- تغییر `Winlogon\Shell` یا `Userinit`.
- ایجاد/تنظیم `Debugger` در Image File Execution Options.
- تغییر تنظیمات Defender، Firewall یا UAC.
- مقدار جدید حاوی مسیر فایل در Temp، AppData یا دستور Script.

**False Positive:** نصب نرم‌افزار، ابزارهای مدیریت Endpoint و Policyهای سازمانی.

**نکته:** Registry Path مهم است، اما مقدار `Details` و Process تغییردهنده نیز باید تحلیل شوند. هر Run Key لزوماً مخرب نیست.

**ATT&CK:** T1547.001، T1112، T1562.001 و T1546.012 در صورت تطبیق.

---

## Event ID 14 — Registry Key/Value Rename

**چه اتفاقی می‌افتد؟**  
تغییر نام Registry Key یا Value را ثبت می‌کند.

**مثال عادی:** نرم‌افزار در فرآیند Upgrade یا Migration نام یک Key را تغییر می‌دهد.

**مثال مشکوک:** Process ناشناس با تغییر نام یا جابه‌جایی Registry Object تلاش می‌کند تنظیمات یا شواهد را تغییر دهد.

**فیلدهای مهم:** `Image`، `TargetObject`، `NewName` و `EventType`؛ نام دقیق فیلد را در Event XML نسخه خود بررسی کن.

**Detection Artifacts:**
- Rename در مسیرهای حساس امنیتی یا Persistence.
- Process غیرمنتظره یا زمان نامتعارف.
- چندین Rename/Delete/SetValue متوالی در یک مسیر حساس.

**False Positive:** نصب‌کننده‌ها، Updateها و Migration.

**Pivot:** Eventهای 12 و 13 اطراف همان زمان و Process؛ مقایسه Registry قبل و بعد.

---

## Event ID 15 — FileCreateStreamHash

**چه اتفاقی می‌افتد؟**  
ایجاد یک Named Data Stream در NTFS را ثبت می‌کند و اطلاعات Hash آن Stream را ارائه می‌دهد. این قابلیت برای بررسی Alternate Data Stream یا ADS مفید است.

**ADS چیست؟**  
NTFS می‌تواند علاوه بر جریان اصلی داده یک فایل، جریان داده نام‌گذاری‌شده دیگری نیز نگهداری کند. در نتیجه داده ممکن است در ظاهر فایل اصلی دیده نشود.

مثال ساختاری:

`report.txt:metadata`

**مثال عادی:** مرورگر برای فایل دانلودشده Streamای به نام `Zone.Identifier` ایجاد می‌کند تا اطلاعات منشأ دانلود را نگه دارد.

**مثال مشکوک:** داده یا Payload در Stream نامعمول ذخیره می‌شود تا از دید ساده فایل‌ها پنهان بماند.

**فیلدهای مهم:** `Image`، `TargetFilename`، `Hash` و `Contents` (در صورت وجود و قابل ثبت بودن).

**Detection Artifacts:**
- نام Stream غیرمعمول و غیر از Zone.Identifier.
- Stream حاوی داده اجرایی یا محتوای غیرمنتظره.
- ایجاد Stream توسط Process مشکوک.
- ارتباط با اجرای فایل یا Script غیرعادی.

**False Positive:** Zone.Identifier در دانلودهای معمولی بسیار رایج است و به‌تنهایی نشانه مخرب بودن نیست.

**ATT&CK:** T1564.004 — NTFS File Attributes.

---

## Event ID 16 — Sysmon Configuration Change

**چه اتفاقی می‌افتد؟**  
تغییر Configuration فعال Sysmon را ثبت می‌کند. تغییر Configuration می‌تواند میزان Telemetry را افزایش یا کاهش دهد.

**مثال عادی:** مدیر امنیتی پس از تست، Configuration جدید را برای کاهش Noise اعمال می‌کند.

**مثال مشکوک:** Ruleهای ثبت Process یا Network حذف می‌شوند و هم‌زمان فعالیت مشکوکی روی Endpoint رخ می‌دهد.

**فیلدهای مهم:** اطلاعات تغییر Configuration و زمان رخداد؛ جزئیات را از Event XML و نسخه Sysmon استخراج کن.

**Detection Artifacts:**
- تغییر Configuration خارج از Change Window.
- کاهش ناگهانی Eventهای مهم پس از تغییر.
- تغییر توسط حساب یا Process غیرمنتظره.
- تغییر هم‌زمان با Event 4 یا اختلال Forwarding.

**False Positive:** تغییرات مجاز تیم Endpoint/SOC، Upgrade و Deployment.

**نکته:** Event 16 تغییر Configuration را نشان می‌دهد، نه لزوماً هویت عامل تغییر را به‌طور کامل. برای Attribution باید با Process و Auditهای دیگر Correlate شود.

**Pivot:** Event 4، لاگ‌های مدیریت Endpoint، فایل Configuration، Change Ticket و نرخ ورود Eventها به SIEM.

**ATT&CK:** T1562.001 در سناریوی دستکاری دفاع.

---

## Event ID 17 — Pipe Created

**چه اتفاقی می‌افتد؟**  
ایجاد Named Pipe را ثبت می‌کند. Named Pipe یکی از روش‌های Inter-Process Communication یا IPC در ویندوز است.

**مثال عادی:** سرویس ویندوز یک Pipe برای ارتباط با برنامه Client ایجاد می‌کند.

**مثال مشکوک:** ابزار حرکت جانبی یا Malware یک Pipe با نام غیرمعمول ایجاد می‌کند تا اجزای مختلف خود را به هم متصل کند.

**فیلدهای مهم:** `Image`، `ProcessGuid`، `PipeName` و زمان.

**Detection Artifacts:**
- نام Pipe مرتبط با ابزارهای شناخته‌شده؛ مانند الگوهای مرتبط با PsExec.
- نام تصادفی یا غیرمعمول در Process مشکوک.
- ایجاد Pipe در زمان اجرای Remote Service یا Process Injection.
- ایجاد تعداد زیادی Pipe توسط Process ناشناس.

**False Positive:** سرویس‌های ویندوز، نرم‌افزارهای سازمانی و ابزارهای مدیریت از Named Pipe زیاد استفاده می‌کنند.

**نکته:** صرف مشاهده نامی مانند PSEXESVC حکم قطعی نیست؛ نسخه ابزار، محیط و زنجیره رخدادها را بررسی کن.

**ATT&CK:** بسته به سناریو T1559 یا تکنیک‌های مرتبط با Remote Services و Lateral Movement.

---

## Event ID 18 — Pipe Connected

**چه اتفاقی می‌افتد؟**  
اتصال یک Process به Named Pipe را ثبت می‌کند.

**مثال عادی:** Client به Pipe ایجادشده توسط یک Windows Service متصل می‌شود.

**مثال مشکوک:** Process ناشناس به Pipe مرتبط با یک ابزار کنترل از راه دور یا Malware متصل می‌شود.

**فیلدهای مهم:** `Image`، `ProcessGuid`، `PipeName` و زمان.

**Detection Artifacts:**
- اتصال Process غیرمنتظره به Pipe حساس.
- ارتباط Event 17 و 18 با Processهای متفاوت.
- Pipeهای مرتبط با ابزارهای شناخته‌شده Remote Execution.
- اتصال در نزدیکی رخدادهای شبکه SMB و اجرای Service.

**False Positive:** IPC عادی بین سرویس‌ها و برنامه‌ها.

**نکته:** Event 17 و 18 را کنار هم تحلیل کن؛ نام Pipe به‌تنهایی برای تعیین ماهیت ارتباط کافی نیست.

---

## Event ID 19 — WMI Event Filter Activity

**چه اتفاقی می‌افتد؟**  
ثبت یک WMI Event Filter را گزارش می‌کند. Filter مشخص می‌کند چه رخدادی یا شرطی باید اتفاق بیفتد تا یک عملیات اجرا شود.

**مثال عادی:** ابزار مدیریت سازمانی برای پایش وضعیت سیستم یک WMI Subscription تعریف می‌کند.

**مثال مشکوک:** مهاجم Filterای می‌سازد که با یک شرط زمانی یا رویداد خاص فعال شود.

**فیلدهای مهم:** `EventNamespace`، `Name`، `Query` و `User`، بسته به Event Schema.

**Detection Artifacts:**
- Filter جدید در Namespace غیرمنتظره.
- Query غیرمعمول یا زمان‌بندی‌شده.
- ایجاد Filter توسط حساب یا Process غیرمرتبط.
- هم‌زمانی با Event 20 و 21.

**False Positive:** ابزارهای مانیتورینگ، Inventory و مدیریت Endpoint.

**نکته:** Event 19 به‌تنهایی نشان نمی‌دهد چه دستوری اجرا خواهد شد؛ Consumer را در Event 20 بررسی کن.

**ATT&CK:** T1546.003 — Windows Management Instrumentation Event Subscription.

---

## Event ID 20 — WMI Event Consumer Activity

**چه اتفاقی می‌افتد؟**  
ثبت یک WMI Event Consumer را گزارش می‌کند. Consumer مشخص می‌کند پس از فعال شدن Filter چه عملی انجام شود.

**مثال عادی:** ابزار مدیریت سیستم از Consumer برای اجرای عملیات مدیریتی مشخص استفاده می‌کند.

**مثال مشکوک:** یک `CommandLineEventConsumer` یا `ActiveScriptEventConsumer` ناشناس برای اجرای فرمان یا Script ثبت می‌شود.

**فیلدهای مهم:** `Name`، `Type` و جزئیات Consumer مانند CommandLine یا Script، بسته به نوع و Schema.

**Detection Artifacts:**
- Consumer از نوع CommandLine یا ActiveScript که مجوز و مالک مشخص ندارد.
- Command حاوی Script Host، PowerShell یا مسیر قابل‌نوشتن.
- Consumer ناشناس که با Filter جدید مرتبط است.

**False Positive:** برخی محصولات مدیریت و مانیتورینگ از WMI Consumer استفاده می‌کنند.

**Pivot:** Event 19 و 21؛ سپس Processهای حاصل از اجرای WMI را با Event 1 بررسی کن.

**ATT&CK:** T1546.003.

---

## Event ID 21 — WMI Consumer-to-Filter Binding

**چه اتفاقی می‌افتد؟**  
اتصال یک WMI Filter به یک Consumer را ثبت می‌کند. این Binding باعث می‌شود Consumer در زمان برآورده شدن شرط Filter فعال شود.

**مثال عادی:** یک راهکار مدیریت Endpoint، Filter و Consumer مجاز خود را به هم متصل می‌کند.

**مثال مشکوک:** مهاجم Filter و Consumer مخرب را به هم Bind می‌کند تا Persistence کامل شود.

**فیلدهای مهم:** نام Filter و Consumer مرتبط و اطلاعات Binding.

**Detection Artifacts:**
- Binding جدید و بدون Change Ticket.
- Filter و Consumer ناشناس یا با نام‌های مبهم.
- Command یا Script غیرمنتظره در Consumer.
- اجرای Process مرتبط پس از Restart یا وقوع شرط تعریف‌شده.

**نکته مهم:** برای تحلیل WMI Persistence باید هر سه Event را کنار هم دید:
- 19 = شرط چه زمانی فعال شود؟
- 20 = چه عملی انجام شود؟
- 21 = کدام شرط به کدام عمل متصل شده است؟

**ATT&CK:** T1546.003.

---

## Event ID 22 — DNS Query

**چه اتفاقی می‌افتد؟**  
درخواست DNS انجام‌شده توسط یک Process را ثبت می‌کند؛ حتی اگر Query موفق نباشد. این Event کمک می‌کند دامنه‌ای که Process قصد ارتباط با آن را داشته شناسایی شود.

**مثال عادی:** `chrome.exe` دامنه یک وب‌سایت را Resolve می‌کند.

**مثال مشکوک:** `powershell.exe` تعداد زیادی دامنه تصادفی یا زیردامنه‌های طولانی را Query می‌کند.

**فیلدهای مهم:** `Image`، `ProcessGuid`، `QueryName`، `QueryStatus`، `QueryResults` و `UtcTime`.

**Detection Artifacts:**
- تعداد زیاد NXDOMAIN در زمان کوتاه (رفتار احتمالی DGA).
- Subdomainهای طولانی و با Entropy بالا (احتمال DNS Tunneling).
- Query به دامنه تازه‌ثبت‌شده یا ناشناخته از Process غیرمنتظره.
- دامنه‌های Dynamic DNS یا سرویس‌های اشتراک‌گذاری توسط Script Interpreter مشکوک.
- الگوی تکراری Query به یک مقصد.

**False Positive:** نرم‌افزارهای Cloud، مرورگرها، ابزارهای امنیتی، Telemetry و برنامه‌هایی که چندین دامنه را آزمایش می‌کنند.

**نکته:** مشاهده Query به یک دامنه عمومی مانند GitHub یا Discord به‌تنهایی بدافزار را ثابت نمی‌کند. Process، مقصد، زمان، حجم و رفتار بعدی را بررسی کن.

**Pivot:** Event 3 برای اتصال به IP؛ Event 1 برای CommandLine؛ Proxy/DNS Resolver برای پاسخ و ترافیک واقعی.

**ATT&CK:** T1071.004، T1568.002 و در سناریوهای مناسب T1071.

---

## Event ID 23 — File Delete Archived

**چه اتفاقی می‌افتد؟**  
حذف فایل را ثبت می‌کند و علاوه بر Event، یک نسخه از فایل حذف‌شده را در ArchiveDirectory ذخیره می‌کند. مسیر پیش‌فرض آرشیو معمولاً `C:\Sysmon` است، اما قابل پیکربندی است.

**مثال عادی:** فایل موقت توسط برنامه پاک می‌شود و Sysmon آن را Archive می‌کند.

**مثال مشکوک:** مهاجم فایل اجرایی یا ابزار خود را پس از اجرا حذف می‌کند تا آثار باقی نماند.

**فیلدهای مهم:** `Image`، `TargetFilename`، `Hashes` و اطلاعات آرشیو/زمان.

**Detection Artifacts:**
- حذف فایل اجرایی یا Dump بلافاصله پس از اجرا.
- حذف فایل توسط Process ناشناس.
- حذف گروهی فایل‌ها در مسیرهای حساس.
- حذف ابزارهای امنیتی یا Logها.

**False Positive:** Cleanup، Update، Installer و برنامه‌های مدیریت فایل.

**نکته عملیاتی:** Archive می‌تواند فضای دیسک را مصرف کند و باید برای ظرفیت، دسترسی، نگهداری و حفاظت از فایل‌های آرشیوی برنامه داشت.

**Pivot:** Event 1 برای Process حذف‌کننده، Event 11 برای زمان ایجاد، Event 26 برای حذف‌های بدون آرشیو.

---

## Event ID 24 — Clipboard Change

**چه اتفاقی می‌افتد؟**  
تغییر محتوای Clipboard سیستم را ثبت می‌کند.

**مثال عادی:** کاربر یک متن را Copy می‌کند.

**مثال مشکوک:** Malware از نوع Clipper محتوای Clipboard را بررسی یا جایگزین می‌کند؛ برای مثال آدرس کیف پول کپی‌شده را با آدرس مهاجم عوض می‌کند.

**فیلدهای مهم:** اطلاعات Process و نوع/محتوای Clipboard در صورت ثبت و پشتیبانی نسخه؛ محتوای حساس ممکن است به دلایل Privacy یا Configuration در دسترس نباشد.

**Detection Artifacts:**
- تغییرات غیرمنتظره Clipboard در زمان انجام تراکنش.
- Process ناشناس یا غیرمرتبط با UI کاربر.
- جایگزینی رشته‌های شبیه آدرس Wallet یا اطلاعات حساس.

**False Positive:** استفاده روزمره کاربر از Copy/Paste و Clipboard Managerها.

**نکته حریم خصوصی:** Clipboard ممکن است شامل Password، Token، اطلاعات شخصی یا داده سازمانی باشد؛ دسترسی و نگهداری این لاگ باید محدود و مطابق Policy باشد.

**ATT&CK:** T1115 — Clipboard Data.

---

## Event ID 25 — Process Tampering

**چه اتفاقی می‌افتد؟**  
Sysmon برخی روش‌های دستکاری Image یک Process را تشخیص می‌دهد؛ از جمله الگوهای مرتبط با Process Hollowing و Process Herpaderping.

**توضیح ساده:** ممکن است Process با هویت یک برنامه معتبر ایجاد شود، اما محتوای اجرایی آن در حافظه تغییر کند تا رفتار واقعی از ظاهر Process متفاوت باشد.

**مثال مشکوک:** یک Process با نام معتبر ایجاد می‌شود اما Image آن در جریان اجرا جایگزین یا دستکاری می‌شود.

**فیلدهای مهم:** `Image`، `ProcessGuid`، `Type` و زمان.

**Detection Artifacts:**
- Event 25 روی Process غیرمنتظره.
- هم‌زمانی با Process Create مشکوک یا Image ناشناس.
- رفتار شبکه‌ای یا دسترسی حافظه غیرمنتظره همان Process.
- اختلاف بین مسیر، Hash، امضا و رفتار Process.

**False Positive:** این Event معمولاً ارزش بررسی بالایی دارد؛ بااین‌حال باید جزئیات Event، نسخه Sysmon و شواهد EDR بررسی شود. آن را بدون تحقیق «قطعاً Malware» اعلام نکن.

**ATT&CK:** T1055.012 (Process Hollowing) و تکنیک‌های مرتبط با Process Injection، مطابق روش مشاهده‌شده.

---

## Event ID 26 — File Delete Detected

**چه اتفاقی می‌افتد؟**  
حذف فایل را ثبت می‌کند، اما برخلاف Event 23 فایل حذف‌شده را Archive نمی‌کند.

**مثال عادی:** برنامه Cache یا فایل موقت خود را حذف می‌کند.

**مثال مشکوک:** Process مشکوک پس از اجرای Payload، فایل آن را حذف می‌کند.

**فیلدهای مهم:** `Image`، `TargetFilename`، `Hashes` و زمان.

**Detection Artifacts:**
- حذف فایل اجرایی تازه‌ساخته‌شده.
- حذف ابزارهای Dump یا فایل‌های موقت پس از Exfiltration.
- حذف گروهی فایل‌ها توسط Process ناشناس.
- حذف فایل در مسیرهای امنیتی یا لاگ.

**False Positive:** Cleanup برنامه‌ها و سیستم‌عامل.

**تفاوت با Event 23:** Event 23 فایل را در ArchiveDirectory ذخیره می‌کند؛ Event 26 فقط رخداد حذف را Log می‌کند.

---

## Event ID 27 — FileBlockExecutable

**چه اتفاقی می‌افتد؟**  
Sysmon بر اساس Configuration، ایجاد فایل اجرایی با فرمت PE را شناسایی و Block می‌کند.

**مثال عادی:** فایل اجرایی در مسیر تحت Policy ایجاد می‌شود و Rule سازمانی آن را مسدود می‌کند.

**مثال مشکوک:** Dropper تلاش می‌کند Payload اجرایی را در مسیر مشخص‌شده ایجاد کند، اما Sysmon آن را Block می‌کند.

**فیلدهای مهم:** مسیر فایل، Process مرتبط، Hash و جزئیات Block طبق Schema نسخه نصب‌شده.

**Detection Artifacts:**
- تلاش Process ناشناس برای ایجاد PE در مسیرهای حساس.
- تکرار تلاش برای نوشتن فایل اجرایی.
- ارتباط با Event 1، 3 یا 11.
- تلاش برای ایجاد Payload پس از اجرای Script یا Office.

**نکته:** این Event فقط زمانی رخ می‌دهد که قابلیت و Ruleهای مربوطه در Configuration تنظیم شده باشند. این رویداد را با FileCreate معمولی اشتباه نگیر؛ ماهیت آن Block است.

**False Positive:** Installerها و ابزارهای توسعه ممکن است فایل اجرایی تولید کنند؛ Policy را قبل از Deployment تست کن.

---

## Event ID 28 — FileBlockShredding

**چه اتفاقی می‌افتد؟**  
تلاش برای File Shredding را شناسایی و Block می‌کند؛ یعنی رفتاری که هدفش پاک‌سازی امن محتوا و دشوار کردن بازیابی فایل است. ابزارهایی مانند SDelete نمونه شناخته‌شده این دسته‌اند.

**مثال عادی:** ابزار پاک‌سازی مجاز در فرآیند از رده خارج کردن دستگاه استفاده می‌شود، اما Rule سازمانی آن را Block می‌کند.

**مثال مشکوک:** Process ناشناس تلاش می‌کند فایل‌ها یا آثار خود را با روش Shredding پاک کند.

**فیلدهای مهم:** Process، مسیر/اطلاعات فایل و جزئیات تشخیص/Block بر اساس Schema.

**Detection Artifacts:**
- تلاش ابزار ناشناس برای Shredding.
- رخداد در نزدیکی حذف فایل‌های حساس یا Logها.
- Process بدون مجوز یا خارج از Change Window.
- تکرار تلاش‌ها روی چندین فایل.

**False Positive:** عملیات پاک‌سازی امن مجاز در IT Asset Disposal.

**نکته:** Event 28 رفتار File Shredding را هدف می‌گیرد؛ آن را با هر نوع File Delete یکی ندان.

---

## Event ID 29 — FileExecutableDetected

**چه اتفاقی می‌افتد؟**  
ایجاد یک فایل اجرایی جدید با ساختار PE را شناسایی می‌کند. PE شامل فرمت‌های رایج Windows مانند EXE و DLL است.

**مثال عادی:** Installer یک فایل اجرایی جدید ایجاد می‌کند.

**مثال مشکوک:** Process دانلودکننده یک Payload جدید در Temp ایجاد می‌کند.

**فیلدهای مهم:** `Image`، `TargetFilename`، `Hashes` و زمان؛ فیلدهای دقیق را از Event XML همان نسخه بررسی کن.

**Detection Artifacts:**
- ایجاد PE در مسیر قابل‌نوشتن کاربر.
- ایجاد فایل توسط Script Interpreter یا Office.
- فایل PE جدید با Hash ناشناخته.
- ارتباط زمانی با DNS و Network Connection به مقصد مشکوک.

**تفاوت با Event 11:** Event 11 ایجاد/بازنویسی فایل را به‌صورت عمومی ثبت می‌کند؛ Event 29 روی تشخیص فایل اجرایی PE تمرکز دارد.

**نکته:** Event 29 به معنی بدافزار بودن فایل نیست. امضا، Hash، مسیر، سازنده و رفتار بعدی را بررسی کن.

---

## Event ID 255 — Error

**چه اتفاقی می‌افتد؟**  
خطاهای داخلی Sysmon را ثبت می‌کند. علت می‌تواند بار زیاد سیستم، مشکل داخلی سرویس، شرایط امنیتی/Integrity یا خطای نرم‌افزار باشد.

**مثال عادی:** در زمان فشار منابع، یک عملیات Sysmon با خطا مواجه می‌شود.

**مثال مشکوک/عملیاتی:** افزایش خطاها هم‌زمان با افت شدید تعداد Eventهای دریافتی رخ می‌دهد؛ در این حالت ممکن است Visibility کاهش یافته باشد.

**فیلدهای مهم:** متن خطا، زمان و اطلاعات مرتبط با وضعیت سرویس.

**Detection Artifacts:**
- افزایش ناگهانی Event 255.
- هم‌زمانی با افت تعداد Eventهای 1، 3 یا سایر Eventهای مورد انتظار.
- خطاهای تکرارشونده پس از Update یا تغییر Configuration.

**False Positive:** خطای منفرد الزاماً حمله نیست؛ ابتدا علت عملیاتی و سلامت سرویس را بررسی کن.

**اهمیت SOC:** Event 255 فقط یک خطای نرم‌افزاری نیست؛ می‌تواند نشانه کاهش کیفیت Telemetry باشد. سلامت منبع داده را نیز مانیتور کن.

---

## 5. همبستگی Eventها و بازسازی حمله

ارزش اصلی Sysmon زمانی مشخص می‌شود که Eventها را در یک Timeline ترکیب کنی.

### سناریو 1 — اجرای مشکوک از طریق Office

| مرحله | Event | شواهد مورد انتظار |
|---|---:|---|
| اجرای اولیه | 1 | Word یا Excel یک Script Interpreter ایجاد می‌کند |
| دریافت فایل | 11 یا 29 | فایل جدید در Temp یا AppData ساخته می‌شود |
| Resolve مقصد | 22 | Process دامنه خارجی را Query می‌کند |
| ارتباط شبکه | 3 | Process به IP مقصد متصل می‌شود |
| پاک‌سازی | 23 یا 26 | فایل موقت پس از اجرا حذف می‌شود |

**سؤال تحلیلگر:** آیا Process ایجادشده توسط Office همان Processی است که فایل را ساخته و به مقصد شبکه متصل شده؟ برای پاسخ، ProcessGuid و ParentProcessGuid را دنبال کن.

### سناریو 2 — Credential Dumping از LSASS

| مرحله | Event | شواهد مورد انتظار |
|---|---:|---|
| اجرای ابزار | 1 | Process ناشناس یا ابزار مشکوک اجرا می‌شود |
| دسترسی به حافظه | 10 | Source به LSASS دسترسی می‌گیرد |
| ایجاد Dump | 11 | فایل DMP در مسیر غیرمعمول ایجاد می‌شود |
| حذف آثار | 23 یا 26 | فایل Dump حذف می‌شود |
| انتقال احتمالی | 3 | ارتباط شبکه‌ای بعدی مشاهده می‌شود |

**نکته:** هیچ‌یک از این رخدادها به‌تنهایی اثبات Credential Dumping نیست. TargetImage، GrantedAccess، Source، فایل خروجی و شواهد EDR را کنار هم قرار بده.

### سناریو 3 — Lateral Movement با PsExec

| مرحله | Event | شواهد مورد انتظار |
|---|---:|---|
| ارتباط SMB | 3 | اتصال به مقصد روی TCP/445 |
| ایجاد Pipe | 17 | Named Pipe مرتبط با Service/ابزار |
| اتصال Pipe | 18 | Process دیگری به Pipe متصل می‌شود |
| اجرای Service | 1 | Process مربوط به سرویس و فرزندهای آن ایجاد می‌شوند |

برای تکمیل تحلیل، Windows Service Control Manager، Security Log و شواهد میزبان مبدأ را هم بررسی کن. Eventهای Sysmon به‌تنهایی تمام جزئیات Remote Service Creation را نشان نمی‌دهند.

### سناریو 4 — WMI Persistence

| مرحله | Event | شواهد مورد انتظار |
|---|---:|---|
| تعریف شرط | 19 | WMI Event Filter ایجاد می‌شود |
| تعریف عمل | 20 | WMI Consumer ایجاد می‌شود |
| اتصال شرط و عمل | 21 | Filter به Consumer متصل می‌شود |
| اجرای بعدی | 1 | Process حاصل از فعال شدن Subscription دیده می‌شود |

**سؤال کلیدی:** Filter چه زمانی فعال می‌شود؟ Consumer چه دستوری اجرا می‌کند؟ چه Processی در نهایت اجرا شده است؟

### سناریو 5 — DLL Side-Loading

| مرحله | Event | شواهد مورد انتظار |
|---|---:|---|
| اجرای برنامه | 1 | برنامه معتبر از مسیر غیرمعمول اجرا می‌شود |
| بارگذاری DLL | 7 | DLL غیرمنتظره از همان پوشه یا مسیر قابل‌نوشتن Load می‌شود |
| ایجاد فایل | 11 | DLL یا فایل همراه آن اخیراً ایجاد شده است |
| ارتباط شبکه | 3 | Process میزبان به مقصد غیرمنتظره وصل می‌شود |

**نکته:** DLL بدون امضا به‌تنهایی مخرب نیست؛ مسیر، Hash، امضای میزبان، DLL Search Order و رفتار بعدی مهم‌اند.

---

## 6. نمونه SPL برای Splunk

> **پیش‌نیاز:** نام Sourcetype و Field Extraction در هر سازمان متفاوت است. مثال‌های زیر با فرض وجود فیلدهای متداول مانند `EventCode` یا `EventID` نوشته شده‌اند. قبل از استفاده، نام واقعی فیلدها و Sourcetype را در محیط خودت بررسی کن. ممکن است لازم باشد `EventCode` را با `EventID` جایگزین کنی.

### 6.1 مشاهده Eventهای Sysmon

```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
| stats count by EventCode, host
| sort - count
```

### 6.2 Office spawning Script Interpreter — Event 1

```spl
index=windows EventCode=1
| eval parent=lower(ParentImage), child=lower(Image)
| where match(parent,"\\(winword|excel|powerpnt|outlook)\.exe$")
  AND match(child,"\\(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe$")
| table _time host User ParentImage ParentCommandLine Image CommandLine ProcessGuid ParentProcessGuid
| sort - _time
```

### 6.3 PowerShell با آرگومان‌های مشکوک — Event 1

```spl
index=windows EventCode=1
| where match(lower(Image),"\\(powershell|pwsh)\.exe$")
| where match(lower(CommandLine),"encodedcommand|frombase64string|downloadstring|windowstyle hidden| -w hidden")
| table _time host User ParentImage Image CommandLine Hashes ProcessGuid
```

### 6.4 اتصال شبکه از Processهای غیرمعمول — Event 3

```spl
index=windows EventCode=3
| where match(lower(Image),"\\(rundll32|regsvr32|mshta|wscript|cscript|powershell|pwsh)\.exe$")
| table _time host User Image Protocol Initiated SourceIp SourcePort DestinationIp DestinationHostname DestinationPort ProcessGuid
| sort - _time
```

### 6.5 DNS Queryهای طولانی — Event 22

```spl
index=windows EventCode=22
| eval query_length=len(QueryName)
| where query_length > 50
| table _time host Image QueryName query_length QueryStatus QueryResults ProcessGuid
| sort - query_length
```

این Search فقط یک Heuristic اولیه است؛ دامنه‌های طولانی مشروع نیز وجود دارند. برای تشخیص Tunneling باید تعداد Query، Entropy، الگوی زیردامنه، Process و مقصد را بررسی کنی.

### 6.6 دسترسی به LSASS — Event 10

```spl
index=windows EventCode=10
| where like(lower(TargetImage),"%\\lsass.exe")
| table _time host SourceImage TargetImage GrantedAccess CallTrace SourceProcessGuid TargetProcessGuid
| sort - _time
```

### 6.7 ایجاد فایل در مسیرهای قابل‌نوشتن — Event 11

```spl
index=windows EventCode=11
| eval path=lower(TargetFilename)
| where like(path,"%\\appdata\\%")
   OR like(path,"%\\temp\\%")
   OR like(path,"%\\users\\public\\%")
| table _time host Image TargetFilename ProcessGuid
| sort - _time
```

### 6.8 Registry Persistence — Event 13

```spl
index=windows EventCode=13
| where match(lower(TargetObject),"currentversion\\run|currentversion\\runonce|winlogon\\shell|winlogon\\userinit")
| table _time host Image TargetObject Details ProcessGuid
| sort - _time
```

### 6.9 WMI Subscription — Event 19/20/21

```spl
index=windows EventCode IN (19,20,21)
| table _time host EventCode Image Name Type Query Destination ProcessGuid
| sort host _time
```

نام و وجود فیلدها در Eventهای WMI می‌تواند متفاوت باشد؛ ابتدا یک Event خام را باز کن و سپس Table را با Schema واقعی تطبیق بده.

### 6.10 Process Tampering — Event 25

```spl
index=windows EventCode=25
| table _time host Image Type ProcessGuid
| sort - _time
```

### 6.11 تغییر وضعیت یا Configuration سرویس Sysmon — Event 4/16

```spl
index=windows EventCode IN (4,16)
| table _time host EventCode *
| sort - _time
```

### 6.12 پایش خطاهای Sysmon — Event 255

```spl
index=windows EventCode=255
| stats count values(Message) as errors by host
| sort - count
```

### نکته‌های SPL

1. ابتدا یک Event خام را باز کن و نام واقعی فیلدها را پیدا کن؛ بعضی Add-onها `EventCode`، بعضی `EventID` و بعضی فیلدهای CIM را ارائه می‌کنند.
2. اگر داده‌ها در XML خام هستند، ممکن است لازم باشد Field Extraction یا Add-on مناسب Sysmon را نصب و تنظیم کنی.
3. Searchهای بالا Detection اولیه‌اند، نه Rule آماده Production.
4. برای کاهش False Positive از Baseline، Allowlist محدود و قابل بازبینی و Context سازمانی استفاده کن.
5. برای Correlation بین Processها تا جای ممکن از ProcessGuid استفاده کن.

---

## 7. روش تحلیل یک Alert در SOC

هنگام مشاهده یک Sysmon Alert این ترتیب را دنبال کن:

### گام 1 — اعتبارسنجی داده
- آیا Host و زمان درست هستند؟
- Event واقعاً از کانال Sysmon آمده؟
- نسخه Sysmon و Configuration چیست؟
- آیا تأخیر یا Gap در جمع‌آوری لاگ وجود دارد؟

### گام 2 — فهمیدن رفتار
- Event دقیقاً چه عملی را ثبت کرده؟
- Process مبدأ و مقصد کدام‌اند؟
- CommandLine و مسیر فایل چیست؟
- کاربر و Integrity Level چه هستند؟

### گام 3 — ساخت Timeline
- Process چه زمانی ایجاد شد؟
- والد آن چه بود؟
- قبل و بعد از رخداد چه Eventهایی ثبت شده؟
- آیا فایل، DNS، اتصال شبکه یا Registry تغییر کرده؟

### گام 4 — بررسی Reputation و Context
- Hash و امضای فایل چیست؟
- مسیر نصب برنامه طبیعی است؟
- این رفتار در Hostهای مشابه هم دیده می‌شود؟
- آیا فعالیت در Change Window یا توسط ابزار IT انجام شده؟

### گام 5 — نتیجه‌گیری
نتیجه را با شواهد بنویس:
- **Benign / Expected:** رفتار با فعالیت مجاز و Baseline سازگار است.
- **Suspicious / Needs Investigation:** شواهد غیرعادی وجود دارد اما برای اثبات کافی نیست.
- **True Positive:** شواهد کافی از رفتار مخرب یا نقض Policy وجود دارد.
- **Inconclusive:** داده ناکافی، Gap لاگ یا محدودیت Visibility وجود دارد.

### گام 6 — مستندسازی
در Ticket حداقل این موارد را ثبت کن:
- Host، User، زمان UTC و Event ID
- Process و Parent، CommandLine و ProcessGuid
- فایل/دامنه/IP مرتبط و Hash در صورت وجود
- Eventهای Correlated و Timeline
- بررسی‌های انجام‌شده و دلیل نتیجه‌گیری
- اقدام پیشنهادی یا اقدام انجام‌شده

---

## 8. نکات مهم مصاحبه SOC T2

### سؤال 1: مهم‌ترین Event ID در Sysmon کدام است؟

پاسخ پیشنهادی: Event 1 یکی از بنیادی‌ترین Eventهاست، چون Process Creation، CommandLine و Parent Process را نشان می‌دهد و مبنای بازسازی Process Tree است. اما «مهم‌ترین» به سناریو بستگی دارد؛ برای LSASS Access، Event 10 و برای DNS رفتارها، Event 22 اهمیت ویژه دارد.

### سؤال 2: تفاوت Event ID 8 و 10 چیست؟

- Event 8 ایجاد Remote Thread در Process دیگر را ثبت می‌کند.
- Event 10 باز شدن Handle و دسترسی یک Process به Process دیگر را ثبت می‌کند.
- Event 10 می‌تواند قبل از برخی روش‌های Injection دیده شود، اما هر ProcessAccess به معنی Injection نیست.
- همه روش‌های Injection الزاماً Event 8 تولید نمی‌کنند.

### سؤال 3: تفاوت Event ID 11 و 29 چیست؟

- Event 11 ایجاد یا بازنویسی فایل را به‌صورت عمومی ثبت می‌کند.
- Event 29 ایجاد فایل اجرایی PE را شناسایی می‌کند.
- برای تحلیل کامل File Drop بهتر است هر دو در صورت فعال بودن بررسی شوند.

### سؤال 4: تفاوت Event ID 23 و 26 چیست؟

Event 23 فایل حذف‌شده را در ArchiveDirectory ذخیره می‌کند؛ Event 26 حذف را ثبت می‌کند، اما فایل را آرشیو نمی‌کند.

### سؤال 5: تفاوت Event ID 19، 20 و 21 چیست؟

- 19: تعریف شرط یا Filter.
- 20: تعریف عمل یا Consumer.
- 21: اتصال Filter به Consumer.
ترکیب این سه، شواهد مهم WMI Event Subscription و Persistence را فراهم می‌کند.

### سؤال 6: چرا Event ID 3 در بعضی محیط‌ها وجود ندارد؟

چون Network Connection Event می‌تواند Volume زیادی تولید کند و در بسیاری از Configurationها به‌صورت پیش‌فرض فعال نیست. باید Configuration، فیلترها و سلامت Collection بررسی شود.

### سؤال 7: آیا Event ID 10 با Target برابر LSASS یعنی Mimikatz اجرا شده؟

خیر. فقط نشان می‌دهد Processی به LSASS دسترسی گرفته است. باید Source، GrantedAccess، CallTrace، امضا، Hash، Process Tree و شواهد Dump را بررسی کرد.

### سؤال 8: ProcessGuid چه مزیتی نسبت به PID دارد؟

PID ممکن است پس از پایان Process دوباره به Process دیگری اختصاص داده شود؛ ProcessGuid شناسه‌ای مناسب‌تر برای Correlation رخدادهای مربوط به همان Process در Sysmon است.

### سؤال 9: اگر Sysmon Event تولید نکند، یعنی فعالیت رخ نداده؟

خیر. ممکن است Event در Configuration فعال نباشد، Rule آن را Exclude کرده باشد، Agent لاگ را Forward نکرده باشد یا سرویس دچار مشکل شده باشد. باید Visibility را اعتبارسنجی کرد.

### سؤال 10: تفاوت Sysmon و Windows Security Auditing چیست؟

Windows Security Auditing رویدادهای Audit سیستم‌عامل را بر اساس Audit Policy ثبت می‌کند. Sysmon Telemetry جزئی‌تری مانند ProcessGuid، Hash، ارتباط Process با شبکه و برخی رفتارهای بین Processها فراهم می‌کند. این دو مکمل یکدیگرند، نه جایگزین کامل هم.

---

## 9. پیکربندی، محدودیت‌ها و منابع

### نکات Configuration

- از Configuration معتبر و نگهداری‌شده استفاده کن؛ برای مثال پیکربندی‌های جامعه‌محور مانند SwiftOnSecurity یا Olaf Hartong's sysmon-modular را پس از بررسی و تست به کار ببر.
- قبل از Production، Ruleها را روی سیستم آزمایشی تست کن.
- Event 7 و Event 3 را با توجه به حجم و نیاز عملیاتی فعال کن.
- Eventهای پرحجم را بدون برنامه نگهداری و ظرفیت‌سنجی فعال نکن.
- تغییرات Configuration را Version Control و Change Management کن.
- برای Event 23 ظرفیت ArchiveDirectory و Retention را کنترل کن.
- سلامت Sysmon و Forwarder را جداگانه مانیتور کن.

### نصب و بررسی نسخه

دریافت Sysmon از وب‌سایت رسمی Microsoft Sysinternals:
https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

نمونه فرمان‌های مدیریتی (با دسترسی Administrator و در محیط مجاز):

```powershell
# نمایش راهنمای Sysmon
sysmon64.exe -?

# نصب Sysmon با فایل پیکربندی
sysmon64.exe -accepteula -i .\sysmonconfig.xml

# اعمال یا به‌روزرسانی Configuration
sysmon64.exe -c .\sysmonconfig.xml

# نمایش Configuration فعال
sysmon64.exe -c

# بررسی سرویس
Get-Service Sysmon*
```

### منابع معتبر برای مطالعه

1. Microsoft Sysmon — مرجع رسمی Eventها و قابلیت‌ها:  
   https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
2. Microsoft — Understanding Sysmon events:  
   https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events
3. Microsoft — Sysmon configuration files:  
   https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files
4. Microsoft — Read and tune Sysmon events:  
   https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/read-tune-sysmon-events
5. SwiftOnSecurity Sysmon Config:  
   https://github.com/SwiftOnSecurity/sysmon-config
6. Olaf Hartong — sysmon-modular:  
   https://github.com/olafhartong/sysmon-modular
7. MITRE ATT&CK:  
   https://attack.mitre.org/

---

## جمع‌بندی نهایی

برای تسلط واقعی بر Sysmon، این مسیر ذهنی را تمرین کن:

1. **Process:** چه چیزی اجرا شد؟ (1 و 5)
2. **Code Loading / Injection:** چه چیزی در حافظه Load یا Inject شد؟ (6، 7، 8، 10، 25)
3. **Network:** کدام Process به کجا وصل شد یا چه دامنه‌ای را Query کرد؟ (3 و 22)
4. **File:** چه فایلی ساخته، تغییر زمان داده، مخفی یا حذف شد؟ (2، 11، 15، 23، 26، 27، 28، 29)
5. **Persistence / Configuration:** چه چیزی در Registry، WMI یا Configuration تغییر کرد؟ (12 تا 14، 16، 19 تا 21)
6. **IPC / Other:** چه ارتباط بین Processها یا فعالیت جانبی رخ داد؟ (9، 17، 18، 24)
7. **Telemetry Health:** آیا خود Sysmon سالم و در حال ثبت داده است؟ (4 و 255)

**یک تحلیلگر SOC T2 صرفاً نمی‌گوید «Event ID 10 مربوط به Process Access است»؛ بلکه توضیح می‌دهد چه Processی، در چه زمانی، با چه سطح دسترسی به کدام Process دسترسی گرفته، آیا این رفتار با نقش آن برنامه سازگار است و چه شواهد مستقلی نتیجه را تأیید می‌کنند.**
