# MITRE ATT&CK Detection Bank — SOC T2 Extended Edition

> مکملِ نسخه اولیه بانک MITRE ATT&CK برای آمادگی مصاحبه و کار عملی SOC Tier 2  
> تمرکز: فهم رفتار مهاجم، انتخاب Telemetry، ساخت Detection، اعتبارسنجی False Positive، Correlation و تصمیم پاسخ‌گویی.
>
> **نکته مهم:** این سند یک فهرست کامل از تمام Techniqueهای MITRE نیست. نمونه‌های منتخب و پرتکرار Enterprise را پوشش می‌دهد. نام تاکتیک‌ها، Technique IDها و Detection Strategyها ممکن است با نسخه ATT&CK تغییر کنند؛ پیش از استفاده عملی، صفحه رسمی هر Technique را بررسی کن.

---

## فهرست مطالب

1. [چطور از این سند استفاده کنی](#1-چطور-از-این-سند-استفاده-کنی)
2. [مدل ذهنی تحلیلگر T2](#2-مدل-ذهنی-تحلیلگر-t2)
3. [Telemetry و Event IDهای کلیدی](#3-telemetry-و-event-idهای-کلیدی)
4. [تاکتیک‌ها و تکنیک‌های منتخب](#4-تاکتیکها-و-تکنیکهای-منتخب)
5. [Detection Engineering؛ از رفتار تا Rule](#5-detection-engineering-از-رفتار-تا-rule)
6. [نمونه‌های Sigma و SPL](#6-نمونههای-sigma-و-spl)
7. [Attack Chainهای تحلیلی](#7-attack-chainهای-تحلیلی)
8. [Triage و Incident Response](#8-triage-و-incident-response)
9. [اشتباهات رایج در مصاحبه SOC T2](#9-اشتباهات-رایج-در-مصاحبه-soc-t2)
10. [تمرین‌های عملی و سوالات سناریومحور](#10-تمرینهای-عملی-و-سوالات-سناریومحور)
11. [منابع رسمی](#11-منابع-رسمی)

---

## 1. چطور از این سند استفاده کنی

برای هر Technique این شش مورد را یاد بگیر:

1. **هدف مهاجم:** مهاجم با این رفتار دنبال چه چیزی است؟
2. **رفتار قابل مشاهده:** دقیقاً چه چیزی روی Endpoint، شبکه، هویت یا سرویس رخ می‌دهد؟
3. **Telemetry:** کدام Log Source این رفتار را ثبت می‌کند؟
4. **Detection Logic:** چه شرط یا Correlationای رفتار را مشکوک می‌کند؟
5. **False Positive:** چه فعالیت قانونی می‌تواند همین Artifact را تولید کند؟
6. **Response:** پس از تأیید، چه اقدام و چه Scopeای لازم است؟

### تفاوت Artifact، Indicator و Detection

- **Artifact:** مدرک فنی خام؛ مانند Process Command Line، Registry Value، DNS Query یا Event ID.
- **IOC:** شناسه‌ای که می‌تواند به فعالیت مخرب مرتبط باشد؛ مانند Hash، IP یا Domain.
- **Behavior / IOA:** الگوی رفتاری؛ مانند Office که PowerShell را اجرا می‌کند و سپس به یک دامنه تازه‌ثبت‌شده متصل می‌شود.
- **Detection:** منطق قابل اجرا که با استفاده از Telemetry، رفتار مشکوک را پیدا می‌کند.
- **Alert:** خروجی یک Detection که باید Triage شود.

یک Event ID به‌تنهایی Detection نیست. برای مثال Sysmon Event ID 10 فقط Process Access را ثبت می‌کند؛ برای تشخیص LSASS access باید SourceImage، TargetImage، GrantedAccess، User، Signature و زمینه رفتاری بررسی شوند.

---

## 2. مدل ذهنی تحلیلگر T2

هنگام دریافت Alert، از این ترتیب استفاده کن:

### 2.1 پنج پرسش اصلی

| پرسش | مواردی که باید بررسی شوند |
|---|---|
| چه کسی؟ | User، SID، Logon ID، Account Type، Privilege |
| کجا؟ | Hostname، IP، Asset Criticality، نقش سیستم |
| چه چیزی اجرا شد؟ | Process، Parent، Grandparent، Command Line، Hash، Signature |
| چه ارتباطی برقرار شد؟ | Source/Destination IP، Port، DNS، URL، Protocol، Bytes |
| بعد از آن چه شد؟ | Persistence، Credential Access، Lateral Movement، Collection، Exfiltration |

### 2.2 Timeline بساز

رویدادها را فقط به‌صورت جداگانه نبین. یک Timeline از چند دقیقه قبل تا بعد از Alert بساز:

- T-15m: ایمیل یا دانلود فایل
- T0: اجرای فایل یا Process مشکوک
- T+1m: اجرای Script Interpreter
- T+2m: DNS و Network Connection
- T+5m: ایجاد فایل یا Registry Persistence
- T+10m: دسترسی به Credential یا Remote Logon

این زمان‌ها صرفاً نمونه یک Timeline هستند، نه زمان‌بندی ثابت حمله.

### 2.3 Correlation Keyهای مهم

- **ProcessGuid:** برای اتصال رویدادهای Sysmon مربوط به یک Process؛ از PID قابل اتکاتر است، چون PID ممکن است مجدداً استفاده شود.
- **Logon ID:** برای اتصال رویدادهای یک Session در Windows Security Log.
- **User SID:** برای شناسایی دقیق حساب، حتی در صورت تغییر نام.
- **Host + Timestamp:** برای همبستگی بین منابع مختلف؛ اختلاف ساعت و Time Zone را کنترل کن.
- **Hashes:** برای Pivot کردن میان فایل‌ها و Endpointها.
- **Network tuple:** Source IP/Port و Destination IP/Port به همراه Protocol.

---

## 3. Telemetry و Event IDهای کلیدی

> وجود Event ID تضمین نمی‌کند که رویداد در SIEM موجود باشد. Audit Policy، Sysmon Configuration، کانال لاگ، دسترسی جمع‌آوری‌کننده و Parser باید بررسی شوند.

### 3.1 Windows Security

| Event ID | مفهوم | کاربرد Hunting |
|---|---|---|
| 4624 | Logon موفق | شناسایی حساب، Logon Type، Source IP و Session |
| 4625 | Logon ناموفق | Brute Force، Password Spraying و تلاش‌های غیرعادی |
| 4648 | استفاده از Explicit Credentials | اجرای برنامه با Credential مشخص، Remote Access |
| 4672 | Special Privileges Assigned | بررسی Privileged Logon؛ به‌تنهایی اثبات حمله نیست |
| 4688 | Process Creation | Process و Command Line در صورت فعال بودن Audit مناسب |
| 4697 | نصب Service | Persistence و Remote Service Creation |
| 4698 | ساخت Scheduled Task | Persistence |
| 4702 | تغییر Scheduled Task | تغییر Action یا Trigger یک Task موجود |
| 4719 | تغییر Audit Policy | کاهش Visibility یا تغییرات مدیریتی |
| 4720 | ساخت User | ایجاد حساب غیرمنتظره |
| 4722 / 4725 | فعال / غیرفعال‌کردن User | تغییر وضعیت حساب |
| 4728 / 4732 / 4756 | افزودن عضو به گروه | Privilege Escalation و Account Manipulation |
| 4738 | تغییر User Account | تغییر مشخصات یا تنظیمات حساب |
| 4740 | Account Lockout | Password Spraying یا تلاش‌های ناموفق پرتعداد |
| 4768 | Kerberos TGT Request | تحلیل Authentication در دامنه |
| 4769 | Kerberos Service Ticket Request | Kerberoasting و الگوهای غیرعادی درخواست TGS |
| 4771 | Kerberos Pre-auth Failure | خطاهای Authentication |
| 4776 | NTLM Credential Validation | استفاده از NTLM و الگوهای غیرعادی |
| 5140 / 5145 | دسترسی به Network Share | SMB، دسترسی به Share و فایل‌های حساس |
| 1102 | Security Audit Log Cleared | پاک‌سازی Security Log |

### 3.2 Sysmon

| Event ID | مفهوم | کاربرد اصلی |
|---|---|---|
| 1 | Process Creation | Process Tree، Command Line، Hash، Parent |
| 2 | File Creation Time Changed | احتمال Timestomping |
| 3 | Network Connection | اتصال Process به مقصد شبکه؛ در Config باید فعال باشد |
| 4 | Sysmon Service State Changed | توقف یا تغییر وضعیت سرویس Sysmon |
| 5 | Process Terminated | پایان Process و تحلیل چرخه عمر |
| 6 | Driver Loaded | بارگذاری Driver و احتمال BYOVD |
| 7 | Image Loaded | DLL Loading و DLL Side-Loading؛ حجم زیاد و نیازمند فیلتر |
| 8 | CreateRemoteThread | نشانه احتمالی Process Injection |
| 9 | RawAccessRead | دسترسی مستقیم به Disk |
| 10 | Process Access | دسترسی Process به Process دیگر؛ از جمله LSASS |
| 11 | File Create | ایجاد فایل، Dropper و Web Shell |
| 12 | Registry Object Create/Delete | ایجاد یا حذف Registry Key |
| 13 | Registry Value Set | تغییر Registry Value و Persistence |
| 14 | Registry Key/Value Rename | تغییر نام Key یا Value |
| 15 | FileCreateStreamHash | ایجاد Alternate Data Stream |
| 16 | Sysmon Configuration Change | تغییر Configuration خود Sysmon |
| 17 / 18 | Pipe Created / Connected | Named Pipe و ارتباط بین Processها |
| 19 / 20 / 21 | WMI Filter / Consumer / Binding | WMI Event Subscription Persistence |
| 22 | DNS Query | DNS توسط Process درخواست‌کننده |
| 23 | File Delete Archived | حذف فایل همراه با آرشیو فایل حذف‌شده |
| 24 | Clipboard Change | تغییر محتوای Clipboard |
| 25 | Process Tampering | رفتارهایی مانند Process Hollowing |
| 26 | File Delete Logged | ثبت حذف فایل بدون آرشیو آن |
| 27 | File Block Executable | مسدودشدن ایجاد فایل اجرایی، در صورت پشتیبانی و تنظیم |
| 28 | File Block Shredding | مسدودشدن رفتار Shredding، در صورت پشتیبانی و تنظیم |
| 29 | File Executable Detected | شناسایی فایل اجرایی جدید، در صورت پشتیبانی و تنظیم |

**نکات مهم Sysmon:**

- Event ID 3 و بسیاری از Eventهای دیگر به Configuration وابسته‌اند؛ نبود رویداد، به معنی نبود رفتار نیست.
- Event ID 7 می‌تواند بسیار پرحجم باشد؛ فقط DLLهای حساس، مسیرهای غیرعادی یا شرایط منتخب را مانیتور کن.
- Event ID 10 را با TargetImage و GrantedAccess تحلیل کن؛ هر Process Access به LSASS الزاماً مخرب نیست.
- Event ID 22 برای DNS مفید است، اما جایگزین DNS Resolver Logs نیست.
- Event ID 23 فایل حذف‌شده را آرشیو می‌کند؛ Event ID 26 حذف را ثبت می‌کند، بدون آرشیو فایل.
- Event ID 4 و 16 برای تشخیص تغییر وضعیت سرویس و Configuration مفیدند.
- جزئیات Eventهای 27 تا 29 به نسخه Sysmon و قابلیت‌های پشتیبانی‌شده وابسته است؛ Schema و مستندات نسخه نصب‌شده را بررسی کن.

### 3.3 PowerShell و سایر منابع

| منبع | Event / Log | کاربرد |
|---|---|---|
| PowerShell Operational | 4103 | Module Logging |
| PowerShell Operational | 4104 | Script Block Logging |
| System | 7045 | نصب Service |
| System | 7036 | تغییر وضعیت Service |
| System | 7040 | تغییر Start Type سرویس |
| TaskScheduler/Operational | 106، 140، 141، 200 | ثبت، تغییر، حذف و اجرای Task؛ با توجه به نسخه و کانال |
| WMI-Activity/Operational | 5857، 5858، 5860، 5861 | فعالیت WMI و Subscription |
| Defender Operational | 1116، 1117، 5001، 5007 | Detection، Action و تغییر تنظیمات |
| RDP LocalSessionManager | 21، 22، 24، 25 | Session Logon، Shell، Disconnect، Reconnect |
| RDP RemoteConnectionManager | 1149 | Authentication موفق RDP؛ به‌تنهایی اثبات Session کامل نیست |
| Firewall | Allow / Deny | ارتباطات ورودی و خروجی |
| DNS Resolver | Query / Response | C2، DNS Tunneling، Domain Reputation |
| Proxy | URL، Method، User-Agent، Bytes | Web Access، Download و Exfiltration |
| EDR | Process، File، Memory، Network | دید یکپارچه Endpoint و Response |

---

## 4. تاکتیک‌ها و تکنیک‌های منتخب

### 4.1 Reconnaissance — شناسایی

**هدف:** جمع‌آوری اطلاعات درباره سازمان، کاربران، دامنه‌ها و سطح حمله.

| Technique | ID | رفتار قابل مشاهده | Telemetry / Detection |
|---|---|---|---|
| Active Scanning | T1595 | Probe کردن IPها و Portهای متعدد | Firewall/IDS/Zeek؛ تعداد مقصد و Port یکتا در بازه کوتاه |
| Vulnerability Scanning | T1595.002 | درخواست به مسیرهای حساس و Payloadهای تست | WAF/Web Logs؛ 404/403 پرتعداد، URIهای مشکوک، User-Agent ابزار |
| Gather Victim Identity Info | T1589 | جمع‌آوری Email و اطلاعات کارکنان | OSINT، Threat Intel، Credential Leak |
| Gather Victim Network Info | T1590 | جمع‌آوری IP Range، Domain و DNS | DNS، Passive DNS، CT Logs، Zone Transfer Attempt |

**FP:** اسکنرهای مجاز، Asset Discovery، Crawler و ابزارهای مانیتورینگ.

**Hunting:** Source IPهایی را پیدا کن که در مدت کوتاه تعداد زیادی مقصد یا Port را Probe کرده‌اند. بررسی کن آیا همان IP بعداً Login یا Exploit موفق داشته است.

### 4.2 Resource Development — آماده‌سازی منابع

**هدف:** آماده‌سازی زیرساخت، حساب، دامنه یا ابزار برای عملیات.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Acquire Infrastructure | T1583 | IP یا Hosting مشکوک | Threat Intel، Passive DNS، Proxy |
| Acquire Domains | T1583.001 | دامنه تازه‌ثبت‌شده یا شبیه برند | WHOIS، Certificate Transparency، DNS |
| Obtain Capabilities | T1588 | ابزار یا Malware شناخته‌شده | Threat Intelligence، Sandbox، Hash |
| Develop Capabilities | T1587 | زیرساخت یا ابزار اختصاصی | Malware Analysis، Certificate و Network Fingerprint |

**نکته SOC:** این تاکتیک غالباً با Threat Intelligence دیده می‌شود؛ لزوماً Artifact مستقیمی روی Endpoint سازمان ندارد.

### 4.3 Initial Access — دسترسی اولیه

**هدف:** ورود اولیه به محیط قربانی.

| Technique | ID | رفتار / Artifact | Telemetry / Detection |
|---|---|---|---|
| Phishing | T1566 | ایمیل با Sender، Link یا Attachment مشکوک | Email Gateway، M365 Audit، Proxy، DNS |
| Spearphishing Attachment | T1566.001 | Office/PDF و اجرای Process فرزند غیرعادی | Sysmon 1، 4688، EDR |
| Exploit Public-Facing Application | T1190 | Exploit روی IIS، VPN، Web App یا سرویس اینترنتی | WAF، Web Logs، EDR، Sysmon 1 |
| External Remote Services | T1133 | دسترسی از VPN یا Remote Service | VPN، Firewall، IdP، 4624 |
| Valid Accounts | T1078 | استفاده از حساب معتبر در Context غیرعادی | 4624، IdP Sign-in، MFA، UEBA |

**Detection نمونه:** Office Process که Script Interpreter یا LOLBin را اجرا می‌کند، به‌خصوص اگر پس از آن Network Connection یا File Drop دیده شود.

**FP:** Add-inهای Office، ابزارهای مدیریت، اسکریپت‌های سازمانی و فعالیت کاربران راه دور.

### 4.4 Execution — اجرا

**هدف:** اجرای Command، Script یا Payload.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Command and Scripting Interpreter: PowerShell | T1059.001 | EncodedCommand، Hidden، Download Cradle، Script Block غیرعادی | Sysmon 1، 4688، PowerShell 4104 |
| Windows Command Shell | T1059.003 | cmd.exe با Parent غیرمنتظره یا دستور Discovery | Sysmon 1، 4688 |
| Windows Management Instrumentation | T1047 | WmiPrvSE.exe و Child Process غیرمعمول | Sysmon 1، WMI Operational |
| User Execution | T1204 | اجرای فایل دانلودشده یا Attachment | Sysmon 1، 11، EDR، Email |
| Visual Basic | T1059.005 | اجرای Script با wscript/cscript | Sysmon 1، 4688 |
| JavaScript | T1059.007 | اجرای Script از مسیر یا Parent غیرمعمول | Sysmon 1، EDR، Browser telemetry |

**FP:** اسکریپت‌های IT، SCCM، نرم‌افزارهای Deployment و ابزارهای Automation.

**Hunting:** Processهایی را پیدا کن که Parent آن‌ها Office، Browser، Web Server یا WMI است و Child آن‌ها PowerShell، cmd، mshta، wscript یا rundll32 است.

### 4.5 Persistence — ماندگاری

**هدف:** حفظ دسترسی پس از Restart، Logoff یا تغییر شرایط.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Scheduled Task/Job | T1053.005 | Task جدید با Action مشکوک | 4698، 4702، TaskScheduler، Sysmon 1 |
| Registry Run Keys / Startup Folder | T1547.001 | Run/RunOnce یا Startup تغییر کرده | Sysmon 12/13/14، 4657، Sysmon 11 |
| Windows Service | T1543.003 | Service جدید یا ImagePath تغییر یافته | 7045، 4697، Sysmon 1/13 |
| Create Account | T1136 | حساب جدید | 4720، 4722 |
| Account Manipulation | T1098 | تغییر عضویت یا مجوز حساب | 4728، 4732، 4756، 4738 |
| WMI Event Subscription | T1546.003 | Filter، Consumer و Binding جدید | Sysmon 19/20/21، WMI Operational |
| Web Shell | T1505.003 | فایل ASPX/PHP ناشناخته در Web Root | Sysmon 11، IIS Logs، FIM |

**FP:** Update Serviceها، Agentهای سازمانی، نصب نرم‌افزار و ابزارهای مدیریت Endpoint.

**Hunting:** Taskها و Serviceهایی را اولویت بده که Binary یا Script آن‌ها در مسیر User-Writable است، Signature معتبر ندارد یا توسط حساب غیرمنتظره ساخته شده‌اند.

### 4.6 Privilege Escalation — ارتقای سطح دسترسی

**هدف:** دسترسی با سطح بالاتر، مانند User به Administrator یا SYSTEM.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Exploitation for Privilege Escalation | T1068 | Exploit، Crash، Driver غیرعادی | EDR، Application Logs، Sysmon 6 |
| UAC Bypass | T1548.002 | Auto-elevated Process همراه با Registry Hijack | Sysmon 1/12/13، EDR |
| Process Injection | T1055 | Process Access، Remote Thread، Hollowing | Sysmon 8/10/25، EDR |
| Access Token Manipulation | T1134 | Token غیرعادی یا NewCredentials | 4624 Type 9، 4648، 4672، EDR |

**FP:** Debuggerها، EDR/AV، ابزارهای مدیریت و نرم‌افزارهای قانونی که Process دیگری را Inspect می‌کنند.

**نکته:** 4672 به‌تنهایی نشان‌دهنده Privilege Escalation نیست؛ باید تغییر Context، Process، حساب و رویدادهای قبل و بعد بررسی شوند.

### 4.7 Defense Evasion — دور زدن دفاع

**هدف:** کاهش احتمال شناسایی یا مخفی‌کردن فعالیت.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Impair Defenses | T1562.001 | خاموش‌کردن Defender یا EDR | Defender 5001/5007، Sysmon 1، EDR |
| Indicator Removal: Clear Windows Event Logs | T1070.001 | پاک‌شدن Log | Security 1102، System 104 |
| Masquerading | T1036 | نام قانونی با مسیر یا Signature نامعتبر | Sysmon 1/7، EDR، File Metadata |
| Obfuscated Files or Information | T1027 | Obfuscation، Encoding، Packed Payload | Sysmon 1، 4104، Sandbox |
| Timestomp | T1070.006 | تغییر زمان فایل | Sysmon 2، NTFS Metadata، EDR |
| Modify Registry | T1112 | تغییر تنظیمات امنیتی یا Persistence | Sysmon 12/13/14، 4657 |

**FP:** تغییرات مجاز GPO، Maintenance، نصب Agent و ابزارهای امنیتی.

**Hunting:** تغییرات Defender یا Audit Policy را با User، Process و Change Ticket تطبیق بده. توقف Agent بدون Change مجاز، به‌ویژه همراه با Process مشکوک، اولویت بالایی دارد.

### 4.8 Credential Access — دسترسی به اعتبارنامه

**هدف:** به‌دست‌آوردن Password، Hash، Ticket یا Token.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| OS Credential Dumping: LSASS Memory | T1003.001 | Process Access به lsass.exe، Dump File | Sysmon 10/11، EDR |
| Security Account Manager | T1003.002 | دسترسی به SAM و Registry Hives | Sysmon 11، 12/13، EDR |
| NTDS | T1003.003 | دسترسی غیرعادی به ntds.dit یا Backup | File Audit، VSS، EDR |
| DCSync | T1003.006 | Directory Replication Request غیرمنتظره | 4662 با SACL مناسب، DC Security Logs |
| Kerberoasting | T1558.003 | TGS Request با RC4 و تعداد SPN غیرعادی | 4769، Domain Controller Logs |
| AS-REP Roasting | T1558.004 | درخواست TGT برای حساب‌های بدون Pre-auth | 4768، AD Configuration |
| Brute Force | T1110 | تلاش‌های Authentication پرتعداد | 4625، 4771، 4776، IdP |
| Password Spraying | T1110.003 | تلاش کم برای تعداد زیادی حساب | 4625، IdP، VPN |

**FP:** ابزارهای Backup، EDR، Identity Management و سرویس‌های سازمانی.

**Hunting:**
- Sysmon 10 با TargetImage برابر lsass.exe و SourceImage ناشناخته.
- 4769 با Encryption Type برابر RC4 و تعداد SPN زیاد برای یک حساب.
- 4662 با Replication Rights توسط حسابی که Domain Controller یا ابزار مجاز نیست.
- تعداد زیاد حساب‌های هدف از یک IP، حتی اگر تعداد تلاش برای هر حساب کم باشد.

### 4.9 Discovery — شناسایی داخلی

**هدف:** شناخت کاربران، Hostها، گروه‌ها، سرویس‌ها و منابع شبکه.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Account Discovery | T1087 | net user، whoami، LDAP Query | Sysmon 1، 4688، AD Logs |
| Domain Trust Discovery | T1482 | nltest، LDAP Trust Query | Sysmon 1، DNS، AD |
| Network Service Discovery | T1046 | اسکن Port و Service | Firewall، IDS، Zeek |
| Remote System Discovery | T1018 | net view، ping sweep، ابزارهای Discovery | Sysmon 1، DNS، Firewall |
| System Information Discovery | T1082 | systeminfo، hostname، OS Query | Sysmon 1، EDR |
| File and Directory Discovery | T1083 | جست‌وجوی گسترده فایل‌ها | EDR، Sysmon 1، File Audit |

**FP:** Inventory، Vulnerability Scanner، Monitoring و IT Administration.

**نکته:** یک دستور Discovery به‌تنهایی ممکن است قانونی باشد. توالی چندین Discovery Command توسط Process یا حساب غیرمعمول، ارزش بیشتری دارد.

### 4.10 Lateral Movement — حرکت جانبی

**هدف:** انتقال از سیستم اولیه به سیستم‌های دیگر.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Remote Services: RDP | T1021.001 | Logon Type 10، RDP Session | 4624، TerminalServices Logs، Firewall |
| SMB/Windows Admin Shares | T1021.002 | ADMIN$، C$، SMB Session | 5140/5145، 4624 Type 3، Sysmon 3 |
| Windows Remote Management | T1021.006 | WinRM Session | WinRM Operational، 4624، Sysmon 1 |
| Remote Service | T1021 | دسترسی Remote به سرویس | Authentication، Firewall، EDR |
| Exploitation of Remote Services | T1210 | Exploit از Host داخلی به Host دیگر | IDS، EDR، Network Logs |
| Pass the Hash | T1550.002 | NTLM و Logon غیرمعمول | 4624، 4776، EDR، Logon Session |

**FP:** Helpdesk، Remote Administration، SCCM و ابزارهای مدیریت سرور.

**Hunting:** یک حساب که در زمان کوتاه به چند Host جدید وارد شده را بررسی کن؛ سپس Processهای اجراشده روی مقصد و ایجاد Service یا Task را Correlate کن.

### 4.11 Collection — جمع‌آوری داده

**هدف:** جمع‌آوری اطلاعات موردنظر پیش از انتقال یا سوءاستفاده.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Data from Local System | T1005 | دسترسی غیرعادی به فایل‌های محلی | EDR، File Audit |
| Data from Network Shared Drive | T1039 | خواندن گسترده Shareها | 5140/5145، File Server Audit |
| Archive Collected Data | T1560 | اجرای ابزار Archive روی فایل‌های حساس | Sysmon 1، File Creation، EDR |
| Email Collection | T1114 | دسترسی یا Export غیرعادی Mailbox | M365 Unified Audit، Mailbox Audit |
| Screen Capture | T1113 | رفتار Screen Capture | EDR، Process Telemetry |

**FP:** Backup، Data Migration، Indexing و فعالیت‌های مجاز کاربر.

**Hunting:** افزایش ناگهانی Read از Shareهای حساس، ایجاد Archiveهای بزرگ و سپس ارتباط خروجی به مقصد ناشناخته را بررسی کن.

### 4.12 Command and Control — فرماندهی و کنترل

**هدف:** حفظ ارتباط میان سیستم آلوده و زیرساخت مهاجم.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Application Layer Protocol | T1071 | ارتباط HTTP/S، DNS یا پروتکل‌های رایج | Proxy، DNS، Zeek، Firewall |
| Web Protocols | T1071.001 | HTTP/S Beaconing | Proxy، Zeek HTTP/SSL، EDR |
| DNS | T1071.004 | DNS برای C2 | DNS Resolver، Sysmon 22 |
| Encrypted Channel | T1573 | TLS یا رمزنگاری سفارشی | Proxy، Zeek SSL، JA3/JA4 |
| Ingress Tool Transfer | T1105 | دانلود Tool/Payload | Proxy، Sysmon 3/11، EDR |
| Proxy | T1090 | استفاده از Proxy یا Relay | Firewall، Proxy، Network Flow |

**Beaconing Indicators:**
- فواصل زمانی نسبتاً منظم میان اتصال‌ها.
- تعداد زیاد Connection کوتاه به مقصد ثابت.
- حجم و الگوی Bytes مشابه.
- Process مبدأ غیرمنتظره.
- دامنه Rare یا تازه‌ثبت‌شده.
- TLS Fingerprint یا User-Agent غیرعادی.

**DNS Tunneling Indicators:**
- Subdomainهای طولانی و Entropy بالا.
- تعداد زیاد Query به یک Registered Domain.
- TXT Queryهای غیرمعمول.
- حجم پاسخ یا تعداد Labelهای غیرعادی.
- نرخ بالای NXDOMAIN.

**FP:** Agentهای Update، EDR، Telemetry، CDN، سرویس‌های Cloud و نرم‌افزارهای دارای Polling.

### 4.13 Exfiltration — خارج‌سازی داده

**هدف:** انتقال داده از محیط قربانی به خارج.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Exfiltration Over C2 Channel | T1041 | افزایش Upload روی کانال ارتباطی موجود | Proxy، Firewall، Zeek، EDR |
| Exfiltration Over Alternative Protocol | T1048 | خروج داده با پروتکل غیرمنتظره | Firewall، DLP، NetFlow |
| Exfiltration Over Web Service | T1567 | Upload به Cloud Storage یا Web Service | Proxy، CASB، DLP، SaaS Audit |
| Automated Exfiltration | T1020 | انتقال خودکار و تکرارشونده | NetFlow، Proxy، EDR |
| Data Transfer Size Limits | T1030 | تقسیم داده به قطعات کوچک | Flow، Proxy، DLP |

**Hunting:** Upload غیرعادی را با User، Host، Process، Destination، زمان، حجم و نوع داده Correlate کن. صرف حجم بالا کافی نیست؛ مقصد و نقش کاربر اهمیت دارد.

### 4.14 Impact — اثرگذاری

**هدف:** تخریب، اختلال، رمزگذاری یا از دسترس خارج‌کردن سرویس.

| Technique | ID | Artifact | Telemetry / Detection |
|---|---|---|---|
| Data Encrypted for Impact | T1486 | تغییر سریع تعداد زیادی فایل و Extension | EDR، File Server Audit، Sysmon 11/23/26 |
| Inhibit System Recovery | T1490 | حذف Shadow Copies یا Backup Catalog | Sysmon 1، 4688، Backup Logs |
| Service Stop | T1489 | توقف سرویس‌های امنیتی یا حیاتی | System 7036، EDR، Sysmon 1 |
| Defacement | T1491 | تغییر محتوای Web یا صفحه | FIM، Web Logs، Sysmon 11 |
| Disk Wipe | T1561 | عملیات تخریب Disk | EDR، Sysmon 1، Storage Logs |

**FP:** Backup Maintenance، Storage Operations، Software Deployment و فعالیت‌های مجاز ادمین.

**اولویت Response:** اگر نشانه رمزگذاری فعال یا تخریب دیده می‌شود، سرعت Containment مهم است؛ اما قبل از اقدام، Scope، شواهد و هماهنگی Incident Commander را در نظر بگیر.

---

## 5. Detection Engineering: از رفتار تا Rule

### 5.1 فرایند ساخت Detection

1. Technique و رفتار دقیق را انتخاب کن.
2. Data Source موردنیاز را مشخص کن.
3. مطمئن شو Log واقعاً جمع‌آوری و Parse می‌شود.
4. منطق اولیه را روی داده تاریخی اجرا کن.
5. False Positiveها را دسته‌بندی کن.
6. Context و Correlation اضافه کن.
7. Severity و Threshold را با Baseline تعیین کن.
8. Rule را با Test Event یا شبیه‌سازی کنترل‌شده اعتبارسنجی کن.
9. مستندات، Owner، Data Dependency و Tuning History را ثبت کن.

### 5.2 قالب مستندسازی Detection

| فیلد | مثال |
|---|---|
| Rule Name | Office Spawning Script Interpreter |
| ATT&CK | T1566.001 / T1059 |
| Data Source | Sysmon Event ID 1 |
| Required Fields | ParentImage، Image، CommandLine، User، ProcessGuid |
| Logic | Office Parent و Script Interpreter Child |
| FP | Macro مجاز، Add-in، Automation |
| Enrichment | Signature، Hash، User، Network Connection |
| Severity | Medium یا High بر اساس Context |
| Response | بررسی فایل اولیه، Process Tree، Network و Scope |

### 5.3 Severity را فقط از روی Technique تعیین نکن

شدت واقعی به این موارد وابسته است:

- Criticality دارایی
- Privilege حساب
- موفق یا ناموفق بودن رفتار
- وجود شواهد بعدی در Attack Chain
- دسترسی به داده حساس
- گستره سیستم‌های درگیر
- Confidence و کیفیت Telemetry

### 5.4 کاهش False Positive

- به‌جای Allowlist بر اساس نام Process، از ترکیب Path + Hash + Signature + Parent + User استفاده کن.
- Exclusionها را محدود، مستند و دارای تاریخ بازبینی کن.
- Threshold را با Baseline واقعی تنظیم کن.
- Alertهای مستقل را با Correlation به یک Incident قابل تحلیل تبدیل کن.
- هرگز رفتار مشکوک را فقط به‌خاطر اینکه Binary امضای معتبر دارد، خودکار مجاز فرض نکن.

---

## 6. نمونه‌های Sigma و SPL

> این Queryها الگوهای شروع هستند. نام Index، Field و Data Model در محیط‌های مختلف متفاوت است. قبل از Production، آن‌ها را با Schema واقعی SIEM تطبیق بده.

### 6.1 Sigma — Office Spawn PowerShell

```yaml
title: Office Application Spawning PowerShell
id: 5d9d4c2b-5d5a-4a9c-a3a1-9c6f4a1b1001
status: experimental
description: Detects Office applications spawning PowerShell.
logsource:
  product: windows
  category: process_creation
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\WINWORD.EXE'
      - '\\EXCEL.EXE'
      - '\\POWERPNT.EXE'
      - '\\OUTLOOK.EXE'
  selection_child:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Approved Office automation and administrative macros
level: high
tags:
  - attack.t1059.001
  - attack.t1566.001
```

### 6.2 Sigma — Scheduled Task Creation via schtasks

```yaml
title: Suspicious Scheduled Task Creation
id: 5d9d4c2b-5d5a-4a9c-a3a1-9c6f4a1b1002
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\schtasks.exe'
    CommandLine|contains:
      - '/create'
  suspicious_action:
    CommandLine|contains:
      - 'AppData'
      - '\\Temp\\'
      - 'powershell'
      - 'wscript'
      - 'mshta'
  condition: selection and suspicious_action
falsepositives:
  - IT deployment and software update tasks
level: medium
tags:
  - attack.t1053.005
```

### 6.3 Sigma — Suspicious Access to LSASS

```yaml
title: Suspicious Process Access to LSASS
id: 5d9d4c2b-5d5a-4a9c-a3a1-9c6f4a1b1003
status: experimental
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
  filter_known:
    SourceImage|endswith:
      - '\\MsMpEng.exe'
  condition: selection and not filter_known
falsepositives:
  - EDR, AV, diagnostic and approved security tools
level: high
tags:
  - attack.t1003.001
```

**نکته:** برای Rule مربوط به LSASS، افزودن GrantedAccessهای پرریسک، امضای فایل و فهرست ابزارهای مجاز ضروری است. مقدار GrantedAccess را بدون توجه به نسخه و Context به‌عنوان معیار قطعی استفاده نکن.

### 6.4 SPL — Office to Script Interpreter

```spl
index=sysmon EventCode=1
| eval parent=lower(ParentImage), child=lower(Image)
| where match(parent, "\\\\(winword|excel|powerpnt|outlook)\\.exe$")
    AND match(child, "\\\\(powershell|pwsh|cmd|wscript|cscript|mshta)\\.exe$")
| table _time host User ParentImage Image CommandLine ProcessGuid ParentProcessGuid
| sort 0 _time
```

### 6.5 SPL — مشکوک بودن دسترسی به LSASS

```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
| stats count values(GrantedAccess) as GrantedAccess
        values(SourceImage) as SourceImage
        values(SourceProcessGuid) as SourceProcessGuid
        by host User TargetImage
| sort - count
```

این Query صرفاً Hunting اولیه است؛ برای Alert Production باید SourceImageهای مجاز، GrantedAccess، Signature و Baseline اضافه شود.

### 6.6 SPL — Password Spraying

```spl
index=wineventlog EventCode=4625
| bin _time span=15m
| stats dc(TargetUserName) as unique_users
        count as failures
        values(TargetUserName) as users
        by IpAddress _time
| where unique_users >= 8 AND failures >= 10
| sort - failures
```

Thresholdها نمونه‌اند؛ آن‌ها را بر اساس تعداد کاربران، NAT، VPN و الگوی Authentication سازمان تنظیم کن.

### 6.7 SPL — Kerberoasting Candidate

```spl
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17
| where Service_Name!="krbtgt" AND NOT like(Service_Name, "%$")
| bin _time span=10m
| stats count as requests
        dc(Service_Name) as unique_spns
        values(Service_Name) as spns
        by Account_Name Client_Address _time
| where unique_spns >= 5
| sort - unique_spns
```

این Rule فقط Candidate می‌سازد. برخی محیط‌ها هنوز RC4 را برای دلایل سازگاری استفاده می‌کنند؛ حساب درخواست‌کننده، SPNها، حجم درخواست و رفتار تاریخی را بررسی کن.

### 6.8 SPL — پاک‌سازی Event Log

```spl
(index=wineventlog EventCode=1102)
OR (index=wineventlog EventCode=104)
| table _time host user EventCode Message
| sort 0 _time
```

---

## 7. Attack Chainهای تحلیلی

### سناریو A — Phishing تا Credential Theft

1. ایمیل حاوی Attachment یا Link دریافت می‌شود.
2. کاربر فایل را اجرا می‌کند.
3. Office یک Script Interpreter را اجرا می‌کند.
4. Script با DNS و HTTPS به مقصد ناشناخته متصل می‌شود.
5. فایل Payload روی Disk ایجاد می‌شود.
6. Process مشکوک به LSASS دسترسی پیدا می‌کند.
7. حساب کاربر برای دسترسی به Hostهای دیگر استفاده می‌شود.

**Telemetry:** Email Gateway، Sysmon 1/3/11/10/22، PowerShell 4104، Security 4624/4625/4776.

**سوال T2:** آیا فقط یک Endpoint درگیر است؟ آیا فایل برای کاربران دیگر هم ارسال شده؟ آیا Credential استفاده‌شده روی Host دیگری دیده می‌شود؟

### سناریو B — Web Server RCE تا Persistence

1. درخواست مشکوک به Web Application.
2. خطای غیرعادی یا رفتار Exploit در IIS/WAF.
3. Process مربوط به Web Server یک Shell ایجاد می‌کند.
4. فایل ناشناخته در Web Root نوشته می‌شود.
5. Web Shell برای Command Execution استفاده می‌شود.
6. Server به مقصد خارجی متصل می‌شود.

**Telemetry:** IIS W3C Logs، WAF، Sysmon 1/3/11، EDR، File Integrity Monitoring.

**نکته:** Parent Process برابر w3wp.exe به‌تنهایی اثبات RCE نیست؛ Command Line، User Context، Request URI، زمان و فایل‌های ایجادشده را Correlate کن.

### سناریو C — Password Spraying تا Lateral Movement

1. تعداد زیادی Login ناموفق برای کاربران مختلف از یک Source.
2. یک Login موفق پس از تلاش‌ها.
3. همان حساب به چند Host جدید وارد می‌شود.
4. روی مقصد، Process یا Service غیرمعمول ایجاد می‌شود.
5. دسترسی به Shareهای حساس مشاهده می‌شود.

**Telemetry:** 4625، 4624، 4776، VPN/IdP، 5140/5145، 7045، Sysmon 1.

**سوال T2:** آیا Login موفق از همان Source است؟ آیا MFA انجام شده؟ آیا کاربر معمولاً به این Hostها دسترسی دارد؟

### سناریو D — Ransomware و Recovery Inhibition

1. اجرای Payload یا Script مشکوک.
2. توقف سرویس‌های حیاتی.
3. حذف Shadow Copy یا Backup Catalog.
4. تغییر سریع تعداد زیادی فایل.
5. ایجاد فایل‌های با Extension جدید یا Note باج‌خواهی.

**Telemetry:** Sysmon 1/11/23/26، EDR، System 7036، Backup Logs، File Server Audit.

**Response:** Isolation کنترل‌شده، جلوگیری از انتشار به Shareها، حفظ شواهد، تعیین Patient Zero، بررسی Exfiltration و بازیابی از Backup معتبر.

### سناریو E — DCSync

1. یک حساب غیرمنتظره از Directory Replication Rights استفاده می‌کند.
2. رویدادهای Directory Service Access روی Domain Controller ثبت می‌شوند.
3. حساب‌های حساس یا سیستم‌های مرتبط با AD در معرض خطر قرار می‌گیرند.

**Telemetry:** Security 4662 با SACL مناسب، AD Object ACL، DC Logs، EDR.

**نکته:** 4662 فقط زمانی مفید است که Audit و SACL مناسب تنظیم شده باشند. وجود یک 4662 بدون بررسی Subject، Object، Access Mask و Replication GUIDها کافی نیست.

---

## 8. Triage و Incident Response

### 8.1 چک‌لیست Triage

- [ ] زمان Alert و Time Zone را تأیید کن.
- [ ] Host و اهمیت دارایی را مشخص کن.
- [ ] User، SID، Logon ID و Privilege را بررسی کن.
- [ ] Process Tree و Command Line را بازسازی کن.
- [ ] Hash، Signature، Path و Reputation فایل را بررسی کن.
- [ ] DNS، Network Connection، Destination و Proxy را بررسی کن.
- [ ] رویدادهای قبل و بعد را Correlate کن.
- [ ] همان IOC و Behavior را در سایر Hostها Hunt کن.
- [ ] FPهای احتمالی و شواهد مخالف را ثبت کن.
- [ ] تصمیم را مستند کن: Close، Monitor، Escalate یا Contain.

### 8.2 چه زمانی Containment لازم است؟

Containment را بر اساس Confidence، Impact و سرعت گسترش تصمیم بگیر. مواردی که معمولاً فوریت بالاتری دارند:

- اجرای فعال Ransomware یا تخریب داده.
- Credential Dumping همراه با شواهد سوءاستفاده.
- C2 فعال از یک Endpoint حساس.
- Lateral Movement در حال گسترش.
- EDR/Defender Tampering همراه با رفتار مخرب دیگر.

اقدامات مانند Isolate Host، Disable Account یا Block Destination باید با Playbook و سطح اختیار سازمان هماهنگ باشند. شواهد و اثر جانبی اقدام را ثبت کن.

### 8.3 قالب گزارش Escalation

```text
Incident:
Severity:
First Seen:
Affected Host(s):
Affected User(s):
ATT&CK Mapping:
Initial Alert:
Confirmed Evidence:
Related Events:
Network Indicators:
Scope:
Actions Taken:
Outstanding Questions:
Recommended Next Steps:
```

---

## 9. اشتباهات رایج در مصاحبه SOC T2

1. گفتن اینکه هر PowerShell یا CMD مشکوک است؛ رفتار و Context مهم است.
2. تکیه بر IOC بدون بررسی Behavior و Process Tree.
3. فرض اینکه نبود Event یعنی رفتار رخ نداده؛ ممکن است Logging فعال نباشد.
4. یکی دانستن Event IDهای Windows Security و Sysmon.
5. فرض اینکه 4624 Type 10 تنها مدرک لازم برای RDP است؛ Session و Network Context را نیز بررسی کن.
6. فرض اینکه 4672 به معنی Privilege Escalation است.
7. بستن Alert فقط به دلیل امضای معتبر فایل.
8. نادیده گرفتن False Negative ناشی از Sysmon Configuration یا Audit Policy.
9. Alert کردن بر اساس Threshold ثابت بدون شناخت Baseline.
10. اعلام True Positive بدون شواهد کافی یا بدون بررسی FP.
11. اجرای Containment بدون بررسی Scope، Business Impact و اختیار عملیاتی.
12. نگاشت Technique به ATT&CK بدون توضیح رفتار و شواهد.

### پاسخ کوتاه مصاحبه‌ای: «چطور یک Alert را بررسی می‌کنی؟»

«ابتدا صحت و Context Alert را بررسی می‌کنم؛ Host، User، Process Tree، Command Line و زمان رخداد را استخراج می‌کنم. سپس Telemetry مرتبط مثل Windows Event، Sysmon، EDR، DNS و Proxy را Correlate می‌کنم تا رفتار قبل و بعد از Alert مشخص شود. در مرحله بعد Scope و False Positive را بررسی می‌کنم و بر اساس Confidence و Impact تصمیم به Close، Escalate یا Containment می‌گیرم. در نهایت Evidence، Timeline و ATT&CK Mapping را مستند می‌کنم.»

---

## 10. تمرین‌های عملی و سوالات سناریومحور

### تمرین 1 — Office → PowerShell

در Sysmon Event ID 1 می‌بینی:
- ParentImage = WINWORD.EXE
- Image = powershell.exe
- CommandLine شامل EncodedCommand

**سوال‌ها:**
1. چه Techniqueهایی محتمل‌اند؟
2. چه Eventهایی را Pivot می‌کنی؟
3. چطور مشخص می‌کنی Script واقعاً اجرا شده؟
4. چه شواهدی برای Network C2 می‌خواهی؟
5. Scope را چطور گسترش می‌دهی؟

### تمرین 2 — LSASS Access

یک Process ناشناس در Sysmon Event ID 10 به lsass.exe دسترسی پیدا کرده است.

**سوال‌ها:**
1. چه Fieldهایی را بررسی می‌کنی؟
2. چه Processهایی ممکن است FP ایجاد کنند؟
3. چه Eventهایی برای پیدا کردن Dump File لازم‌اند؟
4. چگونه بررسی می‌کنی Credential بعداً استفاده شده یا نه؟

### تمرین 3 — Persistence

یک Scheduled Task جدید با Action اجرای PowerShell از AppData ایجاد شده است.

**سوال‌ها:**
1. کدام Windows Eventها و Sysmon Eventها را بررسی می‌کنی؟
2. Creator User و زمان ساخت را چگونه مشخص می‌کنی؟
3. Trigger و Action چه تفاوتی دارند؟
4. آیا Task اجرا شده است؟
5. آیا فایل یا Script هنوز روی Disk وجود دارد؟

### تمرین 4 — DNS Tunneling

یک Host تعداد زیادی Query با Subdomainهای طولانی به یک Domain ثابت می‌فرستد.

**سوال‌ها:**
1. چه ویژگی‌هایی را در DNS Log اندازه می‌گیری؟
2. چه چیزی می‌تواند FP باشد؟
3. چگونه Process مبدأ را پیدا می‌کنی؟
4. آیا پاسخ‌های DNS و حجم ترافیک خروجی با فرضیه سازگارند؟

### تمرین 5 — Lateral Movement

یک حساب در فاصله کوتاه به چند Server جدید Login کرده است.

**سوال‌ها:**
1. Logon Type و Source Address چه اطلاعاتی می‌دهند؟
2. RDP، SMB و WinRM را چطور از هم تفکیک می‌کنی؟
3. چه Eventهایی روی Source و Destination نیاز داری؟
4. چه چیزی نشان می‌دهد Remote Execution رخ داده است؟

### تمرین 6 — Defense Impairment

Defender Configuration تغییر کرده و کمی بعد Sysmon Service متوقف شده است.

**سوال‌ها:**
1. چه Eventهایی را بررسی می‌کنی؟
2. چه Process و Userای تغییر را انجام داده‌اند؟
3. آیا Change Ticket وجود دارد؟
4. چه رفتارهایی قبل و بعد از Tampering دیده می‌شوند؟
5. چه شواهدی برای Escalation لازم است؟

---

## 11. منابع رسمی

- MITRE ATT&CK Enterprise: https://attack.mitre.org/matrices/enterprise/
- MITRE ATT&CK Tactics: https://attack.mitre.org/tactics/enterprise/
- MITRE ATT&CK Techniques: https://attack.mitre.org/techniques/enterprise/
- MITRE ATT&CK Detection: https://attack.mitre.org/detectionstrategies/
- MITRE ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- SigmaHQ Rules: https://github.com/SigmaHQ/sigma
- Sysmon Documentation: https://learn.microsoft.com/sysinternals/downloads/sysmon
- Windows Security Auditing: https://learn.microsoft.com/windows/security/threat-protection/auditing/basic-audit-policy-recommendations
- LOLBAS: https://lolbas-project.github.io/
- Zeek Documentation: https://docs.zeek.org/
- Splunk Security Content: https://github.com/splunk/security_content

---

## برنامه پیشنهادی مطالعه

| مرحله | موضوع | خروجی مورد انتظار |
|---|---|---|
| 1 | Sysmon و Windows Eventها | تشخیص اینکه هر رفتار در کدام Log ثبت می‌شود |
| 2 | Execution و Persistence | تحلیل Process Tree و Registry/Task/Service |
| 3 | Credential Access | تشخیص LSASS، Kerberoasting و DCSync |
| 4 | Lateral Movement | تفکیک RDP، SMB، WinRM و Remote Service |
| 5 | C2 و Exfiltration | تحلیل DNS، Proxy، Beaconing و Upload |
| 6 | Detection Engineering | نوشتن Sigma و SPL و Tuning |
| 7 | Incident Triage | ساخت Timeline، Scope و گزارش Escalation |

**معیار تسلط:** برای هر Technique بتوانی بدون حفظ‌کردن صرفِ ID توضیح بدهی: مهاجم چه می‌کند؟ چه اثری باقی می‌ماند؟ کدام Log آن را نشان می‌دهد؟ چه چیزی FP است؟ و قدم بعدی تحلیلگر چیست؟
