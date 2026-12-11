<div dir="rtl">

# پاسخ‌نامه سؤالات فنی SOC، امنیت و DFIR

> پاسخ‌ها بر اساس ۸۸ عنوان موجود در فایل اکسل تنظیم شده‌اند. توضیحات در سطح مقدماتی تا متوسط و مناسب مرور فنی و مصاحبه هستند.

---

## 1. What is SOC?
مرکز عملیات امنیت (<span dir="ltr">Security Operations Center</span> یا <span dir="ltr">SOC</span>) واحدی متمرکز برای پایش مداوم زیرساخت، شناسایی تهدیدها، تحلیل هشدارها و پاسخ به رخدادهای امنیتی است. <span dir="ltr">SOC</span> با استفاده از ابزارهایی مانند <span dir="ltr">SIEM</span>، <span dir="ltr">EDR</span> و سامانه‌های تحلیل شبکه تلاش می‌کند زمان شناسایی و مهار حملات را کاهش دهد.

## 2. Roles and Duties
* **<span dir="ltr">SOC Tier 1</span>:** پایش هشدارها، بررسی اولیه، حذف موارد آشکارا بی‌خطر، ثبت شواهد و ارجاع موارد مشکوک.
* **<span dir="ltr">SOC Tier 2</span>:** تحلیل عمیق‌تر، همبسته‌سازی رویدادها، تعیین دامنه رخداد، شکار تهدید و پیشنهاد اقدامات مهار.
* **<span dir="ltr">SOC Tier 3</span>:** تحلیل پیشرفته، مهندسی تشخیص، تحلیل بدافزار، <span dir="ltr">Threat Hunting</span> پیشرفته و رسیدگی به رخدادهای پیچیده.
* **<span dir="ltr">SOC Manager</span>:** مدیریت افراد و فرایندها، اولویت‌بندی، گزارش‌دهی، شاخص‌های عملکرد و هماهنگی با سایر تیم‌ها.

## 3. Employee Names
در ساختار <span dir="ltr">SOC</span> معمولاً به‌جای نام اشخاص، عنوان نقش‌ها ثبت می‌شود؛ مانند <span dir="ltr">SOC Analyst</span>، <span dir="ltr">Incident Responder</span>، <span dir="ltr">Threat Hunter</span>، <span dir="ltr">Detection Engineer</span>، <span dir="ltr">SIEM Engineer</span>، <span dir="ltr">SOC Manager</span> و مدیر پاسخ‌گویی به رخداد. نام واقعی کارکنان به ساختار و سازمان مربوط است و از اطلاعات موجود در سؤال قابل تعیین نیست.

## 4. Confluence
<span dir="ltr">Confluence</span> یک ابزار همکاری و مدیریت دانش است که برای مستندسازی فرایندها، دستورالعمل‌ها، گزارش رخدادها، <span dir="ltr">Runbook</span>ها، صورت‌جلسات و دانش فنی تیم استفاده می‌شود. در <span dir="ltr">SOC</span> می‌توان از آن برای نگهداری مستندات <span dir="ltr">Playbook</span>، مراحل تحلیل و درس‌آموخته‌های رخدادها استفاده کرد.

## 5. Incident Flowchart
فلوچارت پاسخ به رخداد، مسیر تصمیم‌گیری و اقدامات تیم را نمایش می‌دهد. روند رایج شامل دریافت هشدار، اعتبارسنجی، طبقه‌بندی و اولویت‌بندی، جمع‌آوری شواهد، تحلیل و تعیین دامنه، مهار، ریشه‌کنی، بازیابی و درس‌آموخته‌هاست. در هر مرحله باید مسئول، ورودی، خروجی و شرایط ارجاع مشخص باشد.

## 6. Blue Team vs SOC
<span dir="ltr">Blue Team</span> مجموعه فعالیت‌ها و افراد مسئول دفاع از سازمان است؛ از سخت‌سازی و مدیریت آسیب‌پذیری تا شکار تهدید و پاسخ به رخداد. <span dir="ltr">SOC</span> معمولاً بخشی عملیاتی از این دفاع است که بر پایش، تحلیل هشدار و هماهنگی پاسخ تمرکز دارد. بنابراین <span dir="ltr">SOC</span> و <span dir="ltr">Blue Team</span> مترادف کامل نیستند.

## 7. Red Team vs Penetration Testing
<span dir="ltr">Penetration Testing</span> با هدف شناسایی و اثبات آسیب‌پذیری‌ها در محدوده و زمان مشخص انجام می‌شود و معمولاً خروجی آن گزارش فنی و پیشنهاد اصلاح است. <span dir="ltr">Red Team</span> تمرینی هدف‌محور و شبیه‌سازی‌شده از حمله واقعی است که توانایی سازمان در پیشگیری، کشف و پاسخ را می‌سنجد؛ ممکن است چند مسیر حمله و تکنیک مهندسی اجتماعی را در محدوده مجاز شامل شود.

## 8. What is Firewall?
فایروال ترافیک ورودی و خروجی شبکه را بر اساس سیاست‌های امنیتی کنترل می‌کند. فایروال می‌تواند بر اساس <span dir="ltr">IP</span>، پورت، پروتکل، وضعیت اتصال، برنامه یا محتوای ترافیک تصمیم بگیرد. انواع رایج آن شامل <span dir="ltr">Network Firewall</span>، <span dir="ltr">Host-based Firewall</span> و <span dir="ltr">Next-Generation Firewall</span> است.

## 9. Vulnerability, Risk and Threat
* **<span dir="ltr">Vulnerability</span>:** ضعف یا نقصی که می‌تواند مورد سوءاستفاده قرار گیرد.
* **<span dir="ltr">Threat</span>:** عامل یا رویدادی با قابلیت ایجاد آسیب، مانند مهاجم، بدافزار یا بلایای طبیعی.
* **<span dir="ltr">Risk</span>:** احتمال وقوع پیامد نامطلوب و میزان اثر آن بر دارایی.

وجود آسیب‌پذیری به‌تنهایی به معنی وقوع حمله نیست؛ ریسک با توجه به تهدید، قابلیت سوءاستفاده و اثر کسب‌وکاری ارزیابی می‌شود.

## 10. MITRE ATT&CK
چارچوبی مبتنی بر دانش عمومی درباره تاکتیک‌ها، تکنیک‌ها و زیرتکنیک‌های مهاجمان است. تاکتیک بیانگر هدف مهاجم (مانند <span dir="ltr">Persistence</span> یا <span dir="ltr">Credential Access</span>) و تکنیک بیانگر روش رسیدن به آن هدف است. از <span dir="ltr">ATT&CK</span> برای <span dir="ltr">Threat Hunting</span>، نگاشت رفتارها، ارزیابی پوشش تشخیص و طراحی <span dir="ltr">Use Case</span> استفاده می‌شود.

## 11. Antivirus
آنتی‌ویروس نرم‌افزاری برای شناسایی، مسدودسازی و گاهی حذف بدافزار است. روش‌های شناسایی می‌توانند <span dir="ltr">Signature-based</span>، <span dir="ltr">Heuristic</span> و <span dir="ltr">Behavioral</span> باشند. اتکا به امضا به‌تنهایی برای تهدیدهای ناشناخته یا حملات بدون فایل کافی نیست.

## 12. EDR
<span dir="ltr">Endpoint Detection and Response</span> فعالیت‌های نقاط پایانی مانند پردازش‌ها، فایل‌ها، رجیستری و ارتباطات شبکه را ثبت و تحلیل می‌کند. <span dir="ltr">EDR</span> امکان بررسی زنجیره اجرای فرایندها، شکار تهدید، قرنطینه فایل و ایزوله‌کردن میزبان را فراهم می‌کند.

## 13. XDR
<span dir="ltr">Extended Detection and Response</span> داده‌های امنیتی چند حوزه مانند <span dir="ltr">Endpoint</span>، شبکه، ایمیل، هویت و <span dir="ltr">Cloud</span> را یکپارچه می‌کند تا تشخیص و پاسخ همبسته‌تری ارائه دهد. تفاوت اصلی آن با <span dir="ltr">EDR</span> گستره منابع داده و دید فراتر از <span dir="ltr">Endpoint</span> است.

## 14. DLP
<span dir="ltr">Data Loss Prevention</span> برای جلوگیری از افشا یا خروج غیرمجاز اطلاعات حساس به کار می‌رود. این راهکار می‌تواند داده را در حالت ذخیره، انتقال یا استفاده بررسی کند و بر اساس محتوا، برچسب یا سیاست سازمانی هشدار دهد یا انتقال را مسدود کند.

## 15. HIDS
<span dir="ltr">Host-based Intrusion Detection System</span> روی میزبان نصب می‌شود و فعالیت‌هایی مانند تغییر فایل‌های حساس، لاگ‌ها، فرایندها و تنظیمات سیستم را پایش می‌کند. <span dir="ltr">HIDS</span> عمدتاً تشخیص‌دهنده است؛ قابلیت جلوگیری به محصول و پیکربندی آن بستگی دارد.

## 16. NIDS
<span dir="ltr">Network-based Intrusion Detection System</span> ترافیک شبکه را در نقاطی مانند <span dir="ltr">TAP</span> یا <span dir="ltr">SPAN</span> پایش و الگوهای مشکوک را شناسایی می‌کند. این سامانه می‌تواند امضاهای حمله، ناهنجاری‌ها و پروتکل‌های غیرعادی را تشخیص دهد، اما معمولاً مانند <span dir="ltr">IPS</span> به‌صورت مستقیم ترافیک را مسدود نمی‌کند.

## 17. CIA Triad
سه اصل پایه امنیت اطلاعات عبارت‌اند از:
* **<span dir="ltr">Confidentiality</span>:** اطلاعات فقط در دسترس افراد مجاز باشد.
* **<span dir="ltr">Integrity</span>:** اطلاعات بدون تغییر غیرمجاز و به‌صورت صحیح باقی بماند.
* **<span dir="ltr">Availability</span>:** اطلاعات و سرویس‌ها هنگام نیاز در دسترس باشند.

## 18. AAA
* **<span dir="ltr">Authentication</span>:** احراز هویت؛ کاربر چه کسی است؟
* **<span dir="ltr">Authorization</span>:** مجوزدهی؛ کاربر چه کاری می‌تواند انجام دهد؟
* **<span dir="ltr">Accounting</span>:** ثبت و حسابرسی فعالیت‌ها؛ چه کاری انجام داده است؟

این سه مفهوم برای کنترل دسترسی و ردیابی فعالیت کاربران استفاده می‌شوند.

## 19. Cyber Kill Chain
مدلی برای توصیف مراحل متداول یک حمله سایبری است: شناسایی (<span dir="ltr">Reconnaissance</span>)، آماده‌سازی (<span dir="ltr">Weaponization</span>)، تحویل (<span dir="ltr">Delivery</span>)، بهره‌برداری (<span dir="ltr">Exploitation</span>)، نصب (<span dir="ltr">Installation</span>)، فرماندهی و کنترل (<span dir="ltr">Command and Control</span>) و اقدامات روی هدف (<span dir="ltr">Actions on Objectives</span>). این مدل به شناسایی نقاط مناسب برای قطع زنجیره حمله کمک می‌کند.

## 20. IOC vs IOA
**<span dir="ltr">IOC</span>** نشانه‌ای قابل‌مشاهده از احتمال آلودگی یا نفوذ است؛ مانند <span dir="ltr">Hash</span> فایل، دامنه یا <span dir="ltr">IP</span> مخرب. **<span dir="ltr">IOA</span>** رفتار یا الگوی عملیاتی مشکوک را نشان می‌دهد؛ مانند اجرای <span dir="ltr">PowerShell</span> رمزگذاری‌شده توسط یک پردازش <span dir="ltr">Office</span>. <span dir="ltr">IOC</span> بیشتر بر شواهد قابل‌مشاهده تکیه دارد، درحالی‌که <span dir="ltr">IOA</span> بر رفتار و زمینه فعالیت تمرکز می‌کند.

## 21. IR Cycle
چرخه رایج <span dir="ltr">Incident Response</span> شامل آماده‌سازی، شناسایی و تحلیل، مهار، ریشه‌کنی، بازیابی و فعالیت‌های پس از رخداد است. در مدل <span dir="ltr">NIST</span>، مراحل به‌صورت <span dir="ltr">Preparation</span>، <span dir="ltr">Detection & Analysis</span>، <span dir="ltr">Containment/Eradication/Recovery</span> و <span dir="ltr">Post-Incident Activity</span> بیان می‌شوند.

## 22. TP, FP, TN, FN
* **<span dir="ltr">True Positive (TP)</span>:** هشدار مثبت و واقعاً مخرب یا مشکوک است.
* **<span dir="ltr">False Positive (FP)</span>:** هشدار مثبت است اما فعالیت در واقع بی‌خطر است.
* **<span dir="ltr">True Negative (TN)</span>:** فعالیت بی‌خطر به‌درستی عادی تشخیص داده شده است.
* **<span dir="ltr">False Negative (FN)</span>:** فعالیت مخرب وجود دارد اما سامانه آن را تشخیص نداده است.

<span dir="ltr">FP</span> زیاد باعث خستگی تحلیلگر و <span dir="ltr">FN</span> زیاد باعث از دست رفتن تهدید می‌شود.

## 23. Zero Trust
مدل <span dir="ltr">Zero Trust</span> بر اصل «هرگز اعتماد نکن، همیشه اعتبارسنجی کن» استوار است. دسترسی باید بر اساس هویت، وضعیت دستگاه، زمینه درخواست و حداقل سطح دسترسی اعطا شود. اعتماد ضمنی صرفاً به دلیل حضور در شبکه داخلی وجود ندارد و دسترسی‌ها به‌طور مستمر ارزیابی می‌شوند.

## 24. OSI Model
مدل <span dir="ltr">OSI</span> ارتباط شبکه را به هفت لایه تقسیم می‌کند:
1. **<span dir="ltr">Physical</span>:** انتقال بیت‌ها
2. **<span dir="ltr">Data Link</span>:** فریم و آدرس <span dir="ltr">MAC</span>
3. **<span dir="ltr">Network</span>:** آدرس‌دهی و مسیریابی <span dir="ltr">IP</span>
4. **<span dir="ltr">Transport</span>:** <span dir="ltr">TCP/UDP</span> و پورت‌ها
5. **<span dir="ltr">Session</span>:** مدیریت نشست
6. **<span dir="ltr">Presentation</span>:** قالب‌بندی، فشرده‌سازی و رمزنگاری
7. **<span dir="ltr">Application</span>:** سرویس‌های قابل‌استفاده برنامه‌ها مانند <span dir="ltr">HTTP</span> و <span dir="ltr">DNS</span>

## 25. TCP/IP
مدل <span dir="ltr">TCP/IP</span> معمولاً چهار لایه دارد: <span dir="ltr">Network Access</span>، <span dir="ltr">Internet</span>، <span dir="ltr">Transport</span> و <span dir="ltr">Application</span>. <span dir="ltr">IP</span> وظیفه آدرس‌دهی و مسیریابی بسته‌ها را دارد؛ <span dir="ltr">TCP</span> انتقال قابل‌اعتماد و ترتیبی را فراهم می‌کند و <span dir="ltr">UDP</span> انتقال بدون تضمین تحویل را با سربار کمتر ارائه می‌دهد.

## 26. ARP
<span dir="ltr">Address Resolution Protocol</span> برای یافتن آدرس <span dir="ltr">MAC</span> متناظر با یک <span dir="ltr">IPv4</span> در شبکه محلی استفاده می‌شود. دستگاه معمولاً <span dir="ltr">ARP Request</span> را به‌صورت <span dir="ltr">Broadcast</span> می‌فرستد و میزبان دارای <span dir="ltr">IP</span> مقصد با <span dir="ltr">ARP Reply</span> پاسخ می‌دهد. جعل پاسخ <span dir="ltr">ARP</span> می‌تواند زمینه حمله <span dir="ltr">ARP Spoofing</span> یا <span dir="ltr">Man-in-the-Middle</span> را ایجاد کند.

## 27. DHCP
<span dir="ltr">Dynamic Host Configuration Protocol</span> تنظیمات شبکه مانند <span dir="ltr">IP</span>، <span dir="ltr">Subnet Mask</span>، <span dir="ltr">Default Gateway</span> و <span dir="ltr">DNS</span> را به‌صورت خودکار اختصاص می‌دهد. فرایند متداول تخصیص آدرس با <span dir="ltr">DORA</span> شناخته می‌شود: <span dir="ltr">Discover</span>، <span dir="ltr">Offer</span>، <span dir="ltr">Request</span> و <span dir="ltr">Acknowledge</span>.

## 28. DNS
<span dir="ltr">Domain Name System</span> نام دامنه را به رکوردهایی مانند <span dir="ltr">IP</span> تبدیل می‌کند. رکوردهای مهم شامل <span dir="ltr">A</span>، <span dir="ltr">AAAA</span>، <span dir="ltr">CNAME</span>، <span dir="ltr">MX</span>، <span dir="ltr">NS</span>، <span dir="ltr">TXT</span> و <span dir="ltr">PTR</span> هستند. در تحلیل امنیتی، دامنه‌های تازه‌ثبت‌شده، درخواست‌های پرتکرار یا طولانی، <span dir="ltr">TXT</span> غیرعادی و الگوهای تونل‌سازی <span dir="ltr">DNS</span> اهمیت دارند.

## 29. Kerberos
<span dir="ltr">Kerberos</span> پروتکل احراز هویت مبتنی بر بلیت است. در <span dir="ltr">Active Directory</span>، کاربر از <span dir="ltr">KDC</span> بلیت اولیه <span dir="ltr">TGT</span> دریافت می‌کند و سپس با استفاده از آن برای سرویس موردنظر <span dir="ltr">Service Ticket</span> می‌گیرد. رمز عبور معمولاً مستقیماً در هر درخواست شبکه ارسال نمی‌شود؛ زمان سیستم و حفاظت از کلیدها اهمیت زیادی دارد.

## 30. Golden Ticket Attack
در حمله <span dir="ltr">Golden Ticket</span> مهاجم با دستیابی به کلید حساب <span dir="ltr">KRBTGT</span> دامنه می‌تواند <span dir="ltr">TGT</span> جعلی تولید کند و خود را به‌عنوان کاربر دلخواه معرفی کند. این حمله می‌تواند دسترسی ماندگار و گسترده ایجاد کند. چرخش امن رمز <span dir="ltr">KRBTGT</span>، بررسی غیرعادی‌بودن بلیت‌ها و پایش رویدادهای <span dir="ltr">Kerberos</span> از اقدامات دفاعی مهم‌اند.

## 31. HTTP Response Codes
کدهای پاسخ <span dir="ltr">HTTP</span> در پنج گروه قرار می‌گیرند:
* **<span dir="ltr">1xx</span>:** اطلاعاتی
* **<span dir="ltr">2xx</span>:** موفقیت؛ مانند <span dir="ltr">200 OK</span> و <span dir="ltr">201 Created</span>
* **<span dir="ltr">3xx</span>:** تغییر مسیر؛ مانند <span dir="ltr">301</span> و <span dir="ltr">302</span>
* **<span dir="ltr">4xx</span>:** خطای سمت درخواست‌دهنده؛ مانند <span dir="ltr">400</span>، <span dir="ltr">401</span>، <span dir="ltr">403</span> و <span dir="ltr">404</span>
* **<span dir="ltr">5xx</span>:** خطای سمت سرور؛ مانند <span dir="ltr">500</span>، <span dir="ltr">502</span> و <span dir="ltr">503</span>

## 32. HTTP Methods
* **<span dir="ltr">GET</span>:** دریافت منبع
* **<span dir="ltr">POST</span>:** ارسال داده یا ایجاد منبع
* **<span dir="ltr">PUT</span>:** ایجاد یا جایگزینی کامل منبع
* **<span dir="ltr">PATCH</span>:** اعمال تغییر جزئی
* **<span dir="ltr">DELETE</span>:** حذف منبع
* **<span dir="ltr">HEAD</span>:** دریافت <span dir="ltr">Header</span> بدون بدنه پاسخ
* **<span dir="ltr">OPTIONS</span>:** مشاهده روش‌های پشتیبانی‌شده
* **<span dir="ltr">TRACE</span>:** بازتاب درخواست؛ معمولاً به دلایل امنیتی غیرفعال می‌شود.

ایمن‌بودن یک درخواست صرفاً از روی نام متد قابل تعیین نیست و به پیاده‌سازی و کنترل دسترسی بستگی دارد.

## 33. SQL Injection
<span dir="ltr">SQL Injection</span> زمانی رخ می‌دهد که ورودی کنترل‌نشده کاربر به‌صورت ناامن در <span dir="ltr">Query</span> پایگاه داده قرار گیرد و ساختار دستور <span dir="ltr">SQL</span> را تغییر دهد. پیامد آن می‌تواند دورزدن احراز هویت، مشاهده یا تغییر داده و در شرایطی اجرای عملیات مخرب روی پایگاه داده باشد.

## 34. SQL Injection Prevention
مهم‌ترین روش دفاعی استفاده از <span dir="ltr">Parameterized Queries</span> یا <span dir="ltr">Prepared Statements</span> است. همچنین باید ورودی‌ها اعتبارسنجی شوند، حساب پایگاه داده حداقل دسترسی داشته باشد، پیام خطاهای حساس افشا نشوند و لایه‌های امنیتی مانند <span dir="ltr">WAF</span> به‌عنوان کنترل مکمل استفاده شوند. فیلترکردن ساده کاراکترها جایگزین <span dir="ltr">Query</span> پارامتری نیست.

## 35. What is XSS?
<span dir="ltr">Cross-Site Scripting</span> زمانی رخ می‌دهد که داده کنترل‌شده توسط مهاجم به‌صورت کد فعال در مرورگر قربانی اجرا شود. انواع رایج آن <span dir="ltr">Stored</span>، <span dir="ltr">Reflected</span> و <span dir="ltr">DOM-based</span> هستند. پیامدها می‌توانند سرقت نشست در شرایط نامناسب، اجرای عملیات به نمایندگی از کاربر یا دست‌کاری محتوای صفحه باشند.

## 36. XSS Prevention
خروجی باید متناسب با محل درج، <span dir="ltr">Context-aware Encoding</span> شود. استفاده از <span dir="ltr">API</span>های امن <span dir="ltr">DOM</span>، پرهیز از قراردادن ورودی غیرقابل‌اعتماد در <span dir="ltr">innerHTML</span>، پاک‌سازی <span dir="ltr">HTML</span> در صورت نیاز و تنظیم <span dir="ltr">Content Security Policy</span> از روش‌های دفاعی‌اند. <span dir="ltr">HttpOnly</span> بودن <span dir="ltr">Cookie</span> می‌تواند دسترسی مستقیم <span dir="ltr">JavaScript</span> به آن را محدود کند، اما به‌تنهایی مانع <span dir="ltr">XSS</span> نیست.

## 37. IDOR
<span dir="ltr">Insecure Direct Object Reference</span> یا <span dir="ltr">IDOR</span> زمانی رخ می‌دهد که برنامه به شناسه‌ای مانند شماره حساب یا شناسه فایل اعتماد کند، بدون اینکه مجوز دسترسی کاربر به همان شیء را بررسی کند. راهکار اصلی، کنترل دسترسی سمت سرور برای هر درخواست و هر شیء است؛ مخفی یا تصادفی‌کردن شناسه به‌تنهایی کافی نیست.

## 38. RFI
<span dir="ltr">Remote File Inclusion</span> آسیب‌پذیری‌ای است که در آن برنامه ورودی کاربر را برای بارگذاری یا <span dir="ltr">Include</span> کردن فایل از منبع راه دور به‌صورت ناامن استفاده می‌کند. بسته به زبان، تنظیمات و شرایط اجرا ممکن است به اجرای کد منجر شود. غیرفعال‌کردن قابلیت <span dir="ltr">Include</span> راه دور در صورت عدم نیاز و استفاده از مسیرهای مجاز و ثابت از راهکارهای دفاعی است.

## 39. LFI
<span dir="ltr">Local File Inclusion</span> زمانی رخ می‌دهد که مهاجم بتواند از طریق ورودی برنامه، فایل محلی غیرمجاز را <span dir="ltr">Include</span> یا بخواند. پیامد آن می‌تواند افشای فایل‌های حساس و در شرایط خاص اجرای کد باشد. استفاده از <span dir="ltr">Allowlist</span> برای فایل‌های مجاز، <span dir="ltr">Canonicalization</span> مسیر و محدودکردن دسترسی سیستم‌عامل ضروری است.

## 40. CSRF
<span dir="ltr">Cross-Site Request Forgery</span> کاربر احراز هویت‌شده را وادار می‌کند بدون اطلاع خود در یک وب‌سایت عملیاتی ناخواسته انجام دهد. دفاع‌ها شامل <span dir="ltr">CSRF Token</span>، بررسی <span dir="ltr">Origin/Referer</span> در شرایط مناسب، <span dir="ltr">Cookie</span> با ویژگی <span dir="ltr">SameSite</span> و طراحی امن عملیات تغییردهنده وضعیت است.

## 41. Linux Process List
برای مشاهده پردازش‌ها می‌توان از `ps aux` یا `ps -ef` استفاده کرد. دستور `top` و ابزار `htop` نمای زنده مصرف منابع را نشان می‌دهند. برای مشاهده درخت پردازش‌ها از `pstree` استفاده می‌شود. گزینه‌ها و خروجی هر دستور برای بررسی <span dir="ltr">PID</span>، کاربر، زمان اجرا و فرمان مفیدند.

## 42. Hidden Directory
در لینوکس نام فایل یا پوشه‌ای که با نقطه شروع شود، به‌طور پیش‌فرض در فهرست معمولی نمایش داده نمی‌شود؛ مانند `.config`. برای نمایش موارد مخفی از `ls -la` استفاده می‌شود. مخفی‌بودن نام، کنترل دسترسی یا حفاظت امنیتی محسوب نمی‌شود.

## 43. Linux Open Ports per Process
برای مشاهده پورت‌های در حال <span dir="ltr">Listen</span> و پردازش مرتبط می‌توان از `sudo ss -lntup` استفاده کرد. دستور `sudo lsof -i -P -n` نیز ارتباطات شبکه و <span dir="ltr">PID</span>/نام پردازش را نشان می‌دهد. دسترسی ریشه ممکن است برای مشاهده اطلاعات تمام پردازش‌ها لازم باشد.

## 44. Linux Disk Management
دستورهای رایج مدیریت دیسک عبارت‌اند از `lsblk` برای نمایش دیسک‌ها و پارتیشن‌ها، `df -h` برای فضای فایل‌سیستم، `du -sh` برای حجم مسیر، `fdisk -l` برای اطلاعات پارتیشن و `mount` برای اتصال فایل‌سیستم. پیش از تغییر پارتیشن یا فرمت‌کردن باید از داده‌ها نسخه پشتیبان تهیه کرد.

## 45. Linux Security
اصول مهم امنیت لینوکس شامل به‌روزرسانی منظم، حداقل‌سازی سرویس‌ها، استفاده از حساب غیرریشه، کنترل مجوز فایل‌ها، <span dir="ltr">SSH</span> امن، فایروال، <span dir="ltr">SELinux</span> یا <span dir="ltr">AppArmor</span>، ثبت و پایش لاگ‌ها و پشتیبان‌گیری است. بررسی ورودها و تغییرات غیرمنتظره نیز در کشف نفوذ اهمیت دارد.

## 46. Linux Process Finding
برای یافتن پردازش با نام مشخص می‌توان از `pgrep -a name` یا `ps aux | grep name` استفاده کرد. دستور `pidof name` نیز <span dir="ltr">PID</span> را برمی‌گرداند. در بررسی امنیتی باید مسیر فایل اجرایی، کاربر اجراکننده، <span dir="ltr">Parent PID</span>، زمان شروع و ارتباطات شبکه پردازش بررسی شوند.

## 47. Linux Create User
برای ایجاد کاربر در توزیع‌های رایج می‌توان از `sudo useradd -m username` استفاده کرد و سپس با `sudo passwd username` رمز عبور تعیین کرد. در برخی توزیع‌ها دستور ساده‌تر `adduser username` نیز وجود دارد. عضویت در گروه‌ها باید بر اساس اصل حداقل دسترسی تنظیم شود.

## 48. Linux Scheduled Tasks
زمان‌بندی وظایف معمولاً با <span dir="ltr">Cron</span> یا <span dir="ltr">systemd timers</span> انجام می‌شود. دستور `crontab -l` وظایف کاربر فعلی را نشان می‌دهد و `crontab -e` برای ویرایش آن است. مسیرهایی مانند `/etc/crontab` و `/etc/cron.*` نیز باید بررسی شوند. در بررسی امنیتی، وظایف ناشناس یا اجرای اسکریپت از مسیرهای قابل‌نوشتن مشکوک‌اند.

## 49. Linux Who Is Logged In
دستور `who` کاربران واردشده را نشان می‌دهد؛ `w` اطلاعات نشست و فعالیت آن‌ها را نمایش می‌دهد. `users` نام کاربران متصل را فهرست می‌کند و `last` سوابق ورود را از فایل‌های ثبت ورود می‌خواند. برای بررسی امنیتی، زمان، مبدأ اتصال و نشست‌های غیرمنتظره اهمیت دارند.

## 50. SSRF
<span dir="ltr">Server-Side Request Forgery</span> زمانی رخ می‌دهد که مهاجم سرور را وادار کند به مقصدی که خودش انتخاب کرده درخواست بفرستد. این ضعف ممکن است دسترسی به سرویس‌های داخلی یا <span dir="ltr">Metadata</span> سرویس‌های ابری را فراهم کند. محدودکردن مقصدهای مجاز، کنترل <span dir="ltr">Redirect</span>، فیلتر <span dir="ltr">IP</span>های داخلی و جداسازی شبکه از راهکارهای مهم دفاعی‌اند.

## 51. Encoding
<span dir="ltr">Encoding</span> تبدیل داده به قالبی دیگر برای انتقال، ذخیره‌سازی یا سازگاری است؛ مانند <span dir="ltr">Base64</span> و <span dir="ltr">URL Encoding</span>. <span dir="ltr">Encoding</span> ذاتاً محرمانگی ایجاد نمی‌کند و معمولاً بدون کلید قابل بازگشت است. در تحلیل لاگ و بدافزار، <span dir="ltr">Decode</span> کردن داده می‌تواند محتوای پنهان‌شده را آشکار کند.

## 52. Hashing
<span dir="ltr">Hashing</span> تابعی یک‌طرفه است که ورودی با اندازه دلخواه را به خروجی با طول مشخص تبدیل می‌کند. برای شناسایی یکپارچگی فایل و تطبیق <span dir="ltr">IOC</span>ها از الگوریتم‌هایی مانند <span dir="ltr">SHA-256</span> استفاده می‌شود. <span dir="ltr">Hash</span> با <span dir="ltr">Encryption</span> تفاوت دارد و برای بازیابی ورودی طراحی نشده است؛ <span dir="ltr">MD5</span> و <span dir="ltr">SHA-1</span> برای کاربردهای امنیتی حساس توصیه نمی‌شوند.

## 53. Encryption
رمزنگاری داده را با استفاده از الگوریتم و کلید به شکلی تبدیل می‌کند که بدون کلید مناسب قابل‌خواندن نباشد. در رمزنگاری متقارن، یک کلید برای رمزگذاری و رمزگشایی استفاده می‌شود؛ در نامتقارن، جفت کلید عمومی و خصوصی وجود دارد. مدیریت و نگهداری امن کلیدها بخش حیاتی امنیت رمزنگاری است.

## 54. CTI Sites
منابع شناخته‌شده اطلاعات تهدید شامل <span dir="ltr">MITRE ATT&CK</span>، <span dir="ltr">CISA</span>، <span dir="ltr">VirusTotal</span>، <span dir="ltr">MalwareBazaar</span>، <span dir="ltr">URLhaus</span>، <span dir="ltr">AlienVault OTX</span>، <span dir="ltr">Abuse.ch</span>، <span dir="ltr">MISP</span> و گزارش‌های تیم‌های تحقیقاتی امنیتی هستند. هر منبع پوشش و کیفیت متفاوتی دارد؛ قبل از مسدودسازی <span dir="ltr">IOC</span> باید اعتبار، زمان مشاهده و زمینه آن بررسی شود.

## 55. CTI
<span dir="ltr">Cyber Threat Intelligence</span> اطلاعات تحلیل‌شده درباره تهدیدها، مهاجمان، زیرساخت‌ها، روش‌ها و اهداف آن‌هاست که برای تصمیم‌گیری امنیتی استفاده می‌شود. سطوح رایج آن <span dir="ltr">Strategic</span>، <span dir="ltr">Operational</span>، <span dir="ltr">Tactical</span> و <span dir="ltr">Technical</span> هستند. <span dir="ltr">CTI</span> باید مرتبط، به‌روز و قابل اقدام باشد، نه صرفاً مجموعه‌ای از <span dir="ltr">IOC</span>ها.

## 56. Registry Persistence Paths
مهاجمان ممکن است برای ماندگاری از کلیدهای اجرای خودکار رجیستری استفاده کنند؛ ازجمله:
* `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
* `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
* مسیرهای متناظر `RunOnce`
* `Winlogon` مانند مقادیر `Shell` و `Userinit`
* `Image File Execution Options` و قابلیت‌های مرتبط مانند `Debugger`

وجود مقدار در این مسیرها به‌تنهایی اثبات بدافزار نیست؛ مسیر فایل، امضا، زمان ایجاد و زمینه اجرا باید بررسی شود.

## 57. DNS Use Case
در <span dir="ltr">SOC</span> می‌توان <span dir="ltr">DNS</span> را برای کشف ارتباط با دامنه‌های مخرب، <span dir="ltr">DGA</span>، <span dir="ltr">DNS Tunneling</span>، درخواست‌های پرتکرار یا غیرعادی، <span dir="ltr">NXDOMAIN</span>های زیاد و ارتباط با دامنه‌های تازه‌ثبت‌شده تحلیل کرد. همبستگی <span dir="ltr">DNS</span> با <span dir="ltr">Endpoint</span>، کاربر، زمان و اتصال شبکه دقت تشخیص را افزایش می‌دهد.

## 58. Kerberos Use Case
تحلیل <span dir="ltr">Kerberos</span> برای کشف حملاتی مانند <span dir="ltr">Kerberoasting</span>، <span dir="ltr">AS-REP Roasting</span>، <span dir="ltr">Pass-the-Ticket</span>، <span dir="ltr">Golden Ticket</span> و درخواست‌های غیرعادی بلیت کاربرد دارد. رویدادهای مهم ویندوز شامل `4768`، `4769` و `4771` هستند. تفسیر رویداد باید با حساب، سرویس، میزبان، زمان و الگوی معمول محیط انجام شود.

## 59. DLLs
<span dir="ltr">Dynamic Link Library</span> کتابخانه‌ای در ویندوز است که توابع و منابع قابل‌استفاده توسط چند برنامه را فراهم می‌کند. برنامه‌ها می‌توانند در زمان اجرا <span dir="ltr">DLL</span>ها را بارگذاری کنند. مهاجمان ممکن است از <span dir="ltr">DLL Search Order Hijacking</span>، <span dir="ltr">Side-Loading</span> یا <span dir="ltr">DLL Injection</span> سوءاستفاده کنند؛ بنابراین مسیر، امضا، <span dir="ltr">Hash</span> و زنجیره بارگذاری <span dir="ltr">DLL</span> اهمیت دارد.

## 60. Hunt Evil Processes
برای شکار پردازش مشکوک باید نام و مسیر فایل، امضای دیجیتال، <span dir="ltr">Hash</span>، <span dir="ltr">Parent/Child Process</span>، <span dir="ltr">Command Line</span>، کاربر اجراکننده، زمان شروع و ارتباطات شبکه بررسی شود. نام پردازش به‌تنهایی معیار قابل اتکایی نیست؛ مقایسه با <span dir="ltr">Baseline</span> و بررسی رفتار واقعی ضروری است.

## 61. Process Injection
<span dir="ltr">Process Injection</span> روشی است که در آن کد داخل فضای حافظه پردازش دیگری اجرا می‌شود تا فعالیت مخرب پنهان یا با سطح دسترسی پردازش هدف انجام شود. نمونه‌های شناخته‌شده شامل <span dir="ltr">DLL Injection</span>، <span dir="ltr">Process Hollowing</span> و <span dir="ltr">Thread Execution Hijacking</span> هستند. پایش رفتارهای حافظه، ایجاد <span dir="ltr">Thread</span> غیرعادی و ارتباط بین پردازش‌ها می‌تواند به کشف آن کمک کند.

## 62. XSS Use Case
در پایش امنیتی وب، نشانه‌های احتمالی <span dir="ltr">XSS</span> شامل ورودی‌های حاوی <span dir="ltr">Payload</span>های مشکوک، پاسخ‌های غیرعادی برنامه، اجرای اسکریپت در مرورگر و گزارش‌های <span dir="ltr">WAF</span> است. برای بررسی باید درخواست و پاسخ <span dir="ltr">HTTP</span>، پارامتر آسیب‌پذیر، <span dir="ltr">Context</span> خروجی و امکان اجرای واقعی کد بررسی شود؛ وجود یک رشته مشکوک به‌تنهایی اثبات آسیب‌پذیری نیست.

## 63. Windows Scheduled Tasks
<span dir="ltr">Task Scheduler</span> اجرای برنامه یا اسکریپت را بر اساس زمان، رویداد یا ورود کاربر مدیریت می‌کند. برای بررسی می‌توان از `schtasks /query /fo LIST /v` و مسیرهای <span dir="ltr">Task Scheduler</span> استفاده کرد. در لاگ <span dir="ltr">Security</span>، رویدادهای `4698` (ایجاد <span dir="ltr">Task</span>)، `4699` (حذف) و `4702` (به‌روزرسانی) می‌توانند مفید باشند؛ ثبت آن‌ها به <span dir="ltr">Audit Policy</span> وابسته است.

## 64. SSRF Use Case
در تحلیل <span dir="ltr">SSRF</span> باید درخواست‌های خروجی سرور به مقصدهای غیرمعمول، <span dir="ltr">IP</span>های <span dir="ltr">Loopback</span> یا <span dir="ltr">Private</span>، سرویس‌های <span dir="ltr">Metadata</span> و تغییرات غیرمنتظره مقصد را بررسی کرد. لاگ وب‌سرور، <span dir="ltr">Proxy</span>، <span dir="ltr">DNS</span> و فایروال را می‌توان با شناسه درخواست و زمان همبسته کرد. وجود درخواست داخلی غیرعادی نیازمند بررسی زمینه و معماری برنامه است.

## 65. How to Check a Suspicious File?
ابتدا فایل را اجرا نکنید و شواهدی مانند مسیر، زمان ایجاد، مالک و <span dir="ltr">Hash</span> را ثبت کنید. سپس <span dir="ltr">Hash</span> را با منابع <span dir="ltr">Threat Intelligence</span> مقایسه کنید، امضای دیجیتال و <span dir="ltr">Metadata</span> را بررسی کنید و در محیط ایزوله با ابزارهای تحلیل استاتیک و در صورت مجاز بودن <span dir="ltr">Dynamic Analysis</span> آن را ارزیابی کنید. نتیجه یک اسکن آنلاین به‌تنهایی قطعی نیست.

## 66. How to Check a Suspicious Process?
<span dir="ltr">PID</span>، مسیر <span dir="ltr">Image</span>، <span dir="ltr">Command Line</span>، <span dir="ltr">Parent PID</span>، کاربر، زمان شروع، امضای فایل و اتصالات شبکه را بررسی کنید. در ویندوز ابزارهایی مانند <span dir="ltr">Task Manager</span>، <span dir="ltr">Process Explorer</span>، <span dir="ltr">Sysmon</span> و <span dir="ltr">EDR</span> مفیدند. پردازش را صرفاً به دلیل نام عجیب متوقف نکنید؛ ابتدا اثر آن بر سیستم و شواهد را ارزیابی و طبق فرایند پاسخ به رخداد عمل کنید.

## 67. How to Check a Suspicious User?
زمان و مبدأ ورود، نوع <span dir="ltr">Logon</span>، گروه‌های عضویت، تغییرات مجوز، فعالیت‌های غیرمعمول و الگوی دسترسی کاربر را بررسی کنید. در ویندوز رویدادهایی مانند `4624` (ورود موفق)، `4625` (ورود ناموفق)، `4672` (مجوز ویژه) و `4720` (ایجاد حساب) مفیدند. باید مشخص شود فعالیت با نقش و الگوی معمول کاربر سازگار است یا خیر.

## 68. How to Check a Suspicious Connection?
آدرس مبدأ و مقصد، پورت، پروتکل، زمان، حجم داده، فرایند مالک اتصال و سابقه ارتباط را بررسی کنید. ابزارهایی مانند `netstat -ano`، `Get-NetTCPConnection`، <span dir="ltr">EDR</span>، <span dir="ltr">Firewall</span> و <span dir="ltr">Zeek</span> می‌توانند کمک کنند. <span dir="ltr">IP</span> ناشناس به‌تنهایی مخرب‌بودن اتصال را ثابت نمی‌کند؛ <span dir="ltr">Reputation</span>، <span dir="ltr">DNS</span>، <span dir="ltr">TLS</span> و رفتار میزبان نیز مهم‌اند.

## 69. Authentication Packages
در ویندوز، <span dir="ltr">Authentication Package</span>ها اجزایی هستند که در فرایند احراز هویت و اعتبارسنجی اعتبارنامه‌ها مشارکت می‌کنند. نمونه‌های مهم شامل <span dir="ltr">Kerberos</span> و `MSV1_0` هستند؛ <span dir="ltr">Negotiate</span> نیز مکانیزمی برای انتخاب پروتکل مناسب است. در تحلیل امنیتی، تغییرات غیرمنتظره در تنظیمات <span dir="ltr">Authentication Packages</span> یا بارگذاری ماژول‌های ناشناس می‌تواند نشانه ماندگاری یا سرقت اعتبارنامه باشد.

## 70. How to Check API Calls?
برای مشاهده <span dir="ltr">API Call</span>ها باید مشخص شود منظور <span dir="ltr">API</span>های سیستم‌عامل یا درخواست‌های وب است. برای <span dir="ltr">API</span>های ویندوز می‌توان از <span dir="ltr">Debugger</span>ها، ابزارهای مانیتورینگ و تحلیل پویا در <span dir="ltr">Sandbox</span> استفاده کرد؛ ابزارهایی مانند <span dir="ltr">API Monitor</span> و <span dir="ltr">WinDbg</span> در سناریوهای مناسب کاربرد دارند. برای <span dir="ltr">Web API</span>، لاگ برنامه، <span dir="ltr">Reverse Proxy</span>، <span dir="ltr">WAF</span> و ابزارهای تست <span dir="ltr">API</span> درخواست‌ها و پاسخ‌ها را ثبت می‌کنند.

## 71. Sysmon Event ID 9
رویداد <span dir="ltr">Sysmon 9</span> با عنوان **<span dir="ltr">RawAccessRead</span>** خواندن داده از یک دستگاه با استفاده از دسترسی خام را ثبت می‌کند. این رفتار می‌تواند در ابزارهای دیسک‌خوان یا فعالیت‌های مشکوک مرتبط با دسترسی مستقیم به دیسک دیده شود. باید <span dir="ltr">Process</span>، <span dir="ltr">Device</span> و زمینه اجرای آن بررسی شود.

## 72. Sysmon Event ID 15
رویداد <span dir="ltr">Sysmon 15</span> با عنوان **<span dir="ltr">FileCreateStreamHash</span>** ایجاد یک جریان نام‌دار فایل (<span dir="ltr">Named File Stream</span>) را ثبت می‌کند و <span dir="ltr">Hash</span> جریان را نیز ارائه می‌دهد. این رویداد برای بررسی <span dir="ltr">Alternate Data Streams</span> یا <span dir="ltr">ADS</span> مفید است؛ زیرا برخی مهاجمان ممکن است از آن برای پنهان‌سازی داده استفاده کنند.

## 73. Sysmon Event ID 8
رویداد <span dir="ltr">Sysmon 8</span> با عنوان **<span dir="ltr">CreateRemoteThread</span>** ایجاد <span dir="ltr">Thread</span> در پردازش دیگر را ثبت می‌کند. این رفتار می‌تواند با <span dir="ltr">Process Injection</span> مرتبط باشد، اما برخی نرم‌افزارهای مشروع نیز از آن استفاده می‌کنند. پردازش مبدأ و مقصد، شناسه‌ها، زمان و سایر شواهد باید بررسی شوند.

## 74. Sysmon Event ID 1 – Original File Name
رویداد <span dir="ltr">Sysmon 1</span> با عنوان **<span dir="ltr">Process Create</span>** ایجاد پردازش را ثبت می‌کند. فیلد `OriginalFileName` نام اصلی درج‌شده در <span dir="ltr">Metadata</span> فایل اجرایی است و می‌تواند در شناسایی فایل‌هایی که به نام برنامه‌های معتبر تغییر نام داده‌اند کمک کند. این فیلد به‌تنهایی قابل‌اعتماد قطعی نیست و باید با مسیر، <span dir="ltr">Hash</span> و امضای دیجیتال تطبیق داده شود.

## 75. Malware Analysis Tools
ابزارهای متداول تحلیل بدافزار عبارت‌اند از:
* **<span dir="ltr">Static</span>:** <span dir="ltr">PEStudio</span>، <span dir="ltr">Detect It Easy (DIE)</span>، <span dir="ltr">FLOSS</span>، `strings` و ابزارهای بررسی <span dir="ltr">PE</span>
* **<span dir="ltr">Dynamic</span>:** <span dir="ltr">ANY.RUN</span>، <span dir="ltr">CAPE Sandbox</span>، <span dir="ltr">Cuckoo</span> و <span dir="ltr">Process Monitor</span>
* **<span dir="ltr">Memory/Debugging</span>:** <span dir="ltr">Volatility</span>، <span dir="ltr">WinDbg</span> و <span dir="ltr">x64dbg</span>
* **<span dir="ltr">Network</span>:** <span dir="ltr">Wireshark</span> و <span dir="ltr">Fiddler</span>

تحلیل پویا باید در محیط آزمایشگاهی ایزوله و کنترل‌شده انجام شود.

## 76. Forensic Tools
ابزارهای شناخته‌شده <span dir="ltr">DFIR</span> شامل <span dir="ltr">Autopsy</span> و <span dir="ltr">The Sleuth Kit</span> برای بررسی دیسک، <span dir="ltr">FTK Imager</span> برای تهیه و مشاهده <span dir="ltr">Image</span>، <span dir="ltr">Magnet AXIOM</span> و <span dir="ltr">EnCase</span> برای تحلیل شواهد، <span dir="ltr">Volatility</span> برای حافظه، <span dir="ltr">KAPE</span> برای جمع‌آوری آرتیفکت‌ها و <span dir="ltr">Eric Zimmerman's Tools</span> برای تحلیل آرتیفکت‌های ویندوز هستند. حفظ زنجیره نگهداری شواهد (<span dir="ltr">Chain of Custody</span>) ضروری است.

## 77. Shimcache
<span dir="ltr">Shimcache</span> یا <span dir="ltr">AppCompatCache</span> آرتیفکتی در ویندوز است که برای سازگاری برنامه‌ها نگهداری می‌شود و می‌تواند اطلاعاتی درباره مسیر فایل‌های اجرایی مشاهده‌شده در سیستم ارائه دهد. تفسیر آن وابسته به نسخه ویندوز است و وجود یک ورودی لزوماً اثبات اجرای فایل نیست.

## 78. Amcache
<span dir="ltr">Amcache</span> آرتیفکتی ویندوز است که اطلاعاتی درباره برنامه‌ها و فایل‌های اجرایی مشاهده‌شده یا نصب‌شده نگهداری می‌کند؛ ازجمله مسیر، اطلاعات نسخه و در برخی شرایط <span dir="ltr">Hash</span>. برای ساخت <span dir="ltr">Timeline</span> و بررسی حضور فایل مشکوک مفید است، اما وجود رکورد به‌تنهایی اثبات اجرای قطعی نیست.

## 79. Prefetch
<span dir="ltr">Prefetch</span> قابلیتی در ویندوز برای بهبود سرعت اجرای برنامه‌هاست و فایل‌هایی در مسیر `C:\Windows\Prefetch` ایجاد می‌کند. این آرتیفکت می‌تواند نام برنامه، مسیر و اطلاعاتی درباره دفعات یا زمان‌های اجرای آن را نشان دهد. فعال‌بودن و جزئیات آن به نسخه و تنظیمات ویندوز وابسته است.

## 80. SRUM
<span dir="ltr">System Resource Usage Monitor</span> داده‌هایی درباره مصرف منابع و فعالیت برنامه‌ها، مانند شبکه، <span dir="ltr">CPU</span> و انرژی، نگهداری می‌کند. پایگاه داده اصلی معمولاً در مسیر `C:\Windows\System32\sru\SRUDB.dat` قرار دارد. <span dir="ltr">SRUM</span> برای ساخت <span dir="ltr">Timeline</span> و بررسی فعالیت برنامه‌ها و مصرف شبکه در بازه‌های زمانی مفید است.

## 81. Shellbags
<span dir="ltr">Shellbags</span> آرتیفکت‌هایی در رجیستری ویندوز هستند که اطلاعاتی درباره نحوه مشاهده پوشه‌ها توسط کاربر در <span dir="ltr">Windows Explorer</span> نگهداری می‌کنند. آن‌ها می‌توانند برای بررسی دسترسی یا مرور پوشه‌ها، حتی در برخی موارد پس از حذف پوشه، سرنخ فراهم کنند؛ اما باید با سایر شواهد تطبیق داده شوند.

## 82. Jump Lists
<span dir="ltr">Jump Lists</span> تاریخچه و دسترسی سریع به فایل‌ها و منابعی را که با برنامه‌ها استفاده شده‌اند ثبت می‌کنند. این آرتیفکت‌ها می‌توانند نام فایل، مسیر و زمان‌های مرتبط با فعالیت کاربر را نشان دهند. مسیر متداول آن‌ها `%AppData%\Microsoft\Windows\Recent\AutomaticDestinations` و `CustomDestinations` است.

## 83. UserAssist
<span dir="ltr">UserAssist</span> مجموعه‌ای از کلیدهای رجیستری است که اطلاعاتی درباره اجرای برخی برنامه‌ها از طریق رابط گرافیکی ویندوز نگهداری می‌کند. داده‌ها معمولاً در مسیر `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist` قرار دارند و نام برخی مقادیر با <span dir="ltr">ROT13</span> رمزگذاری شده است. این آرتیفکت برای تحلیل فعالیت کاربر مفید است، اما همه روش‌های اجرای برنامه را پوشش نمی‌دهد.

## 84. BAM/DAM
<span dir="ltr">Background Activity Moderator (BAM)</span> و <span dir="ltr">Desktop Activity Moderator (DAM)</span> اجزایی از ویندوز هستند که با مدیریت فعالیت برنامه‌ها در پس‌زمینه و وضعیت دستگاه مرتبط‌اند. داده‌های <span dir="ltr">BAM</span> می‌توانند اطلاعاتی درباره اجرای برخی فایل‌های اجرایی و زمان آخرین فعالیت ارائه دهند. مسیر رجیستری رایج شامل `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings` است؛ تفسیر آن باید با نسخه ویندوز و سایر آرتیفکت‌ها تطبیق داده شود.

## 85. SIEM Dashboards
داشبورد <span dir="ltr">SIEM</span> نمایی خلاصه و بصری از وضعیت امنیتی ارائه می‌دهد؛ مانند تعداد هشدارها، رخدادهای بحرانی، روند زمانی، دارایی‌های درگیر، منابع برتر و وضعیت <span dir="ltr">Use Case</span>ها. داشبورد مؤثر باید مبتنی بر نیاز عملیاتی، دارای فیلترهای مناسب و متصل به داده معتبر باشد و از نمایش صرفاً اعداد بدون زمینه پرهیز کند.

## 86. SIEM Discover
در <span dir="ltr">Splunk</span>، بخش **<span dir="ltr">Search & Reporting</span>** و قابلیت‌های جست‌وجو برای بررسی رویدادهای خام و استخراج داده استفاده می‌شوند؛ در <span dir="ltr">Elastic</span>، بخش **<span dir="ltr">Discover</span>** برای جست‌وجو و مشاهده اسناد و لاگ‌های ایندکس‌شده کاربرد دارد. تحلیلگر در <span dir="ltr">Discover</span> معمولاً بازه زمانی، <span dir="ltr">Data View</span>، فیلدها و عبارت جست‌وجو را انتخاب می‌کند تا رویدادها را بررسی کند.

## 87. SIEM Visualization
<span dir="ltr">Visualization</span> تبدیل داده‌های رویدادی به نمودار و نمایش قابل فهم است؛ مانند نمودار زمانی، <span dir="ltr">Bar Chart</span>، <span dir="ltr">Pie Chart</span>، جدول و نقشه. انتخاب نوع نمودار باید با سؤال تحلیلی متناسب باشد. برای مثال، نمودار زمانی روند هشدارها و نمودار میله‌ای مقایسه میزبان‌ها را نشان می‌دهد.

## 88. SIEM Use Case
<span dir="ltr">Use Case</span> در <span dir="ltr">SIEM</span> یک سناریوی تشخیص مشخص است که منابع داده، منطق جست‌وجو یا همبستگی، شرط هشدار، شدت، توضیح و اقدام پیشنهادی را تعریف می‌کند. نمونه آن تشخیص تعداد زیاد ورود ناموفق و سپس ورود موفق از یک مبدأ است. هر <span dir="ltr">Use Case</span> باید تست، تنظیم، مستندسازی و از نظر <span dir="ltr">False Positive</span> و پوشش تهدید بازبینی شود.

---

**یادداشت:** برخی آرتیفکت‌ها و رویدادهای ویندوز بسته به نسخه سیستم‌عامل، تنظیمات <span dir="ltr">Audit</span> و پیکربندی ابزار ممکن است رفتار یا میزان داده متفاوتی داشته باشند. در تحلیل واقعی، هیچ آرتیفکت منفردی را بدون شواهد مکمل، اثبات قطعی فعالیت مخرب یا اجرای برنامه در نظر نگیرید.

---

# پاسخ‌نامه مصاحبه فنی SOC Analyst Tier 1 (۱۰۷ سؤال)

**ساختار هر پاسخ:** مفهوم ← جزئیات فنی ← دید <span dir="ltr">SOC</span> ← مثال/دستور ← جمله قابل‌دفاع در مصاحبه.  
عمق پاسخ‌ها با ضریب سؤال متناسب است: سؤال‌های ضریب ۴ و ۵ مفصل‌تر هستند.

## قاعده طلایی: «نشانه مشکوک» ≠ «اثبات حمله»

| سطح | تعریف | مثال |
| :--- | :--- | :--- |
| **<span dir="ltr">Indicator</span> (نشانه)** | رفتار غیرعادی که فقط شک ایجاد می‌کند | ۲۰ تا `4625` از یک <span dir="ltr">IP</span> |
| **<span dir="ltr">Suspicious Activity</span>** | نشانه + زمینه تقویت‌کننده | همان <span dir="ltr">IP</span> بعد از آن، `4624` موفق از نوع `10` گرفته است |
| **<span dir="ltr">Confirmed Compromise</span>** | شواهد مستقل از چند منبع که اثر واقعی را نشان می‌دهند | بعد از لاگین، پروسس ناشناس، اتصال خروجی به <span dir="ltr">C2</span> و <span dir="ltr">Persistence</span> |

در پاسخ‌ها از این چارچوب استفاده کنید: «این نشانه مشکوک است، برای تأیید باید X و Y را بررسی کنم.»  
هر <span dir="ltr">Alert</span> یکی از سه برچسب **<span dir="ltr">True Positive / False Positive / Benign True Positive</span>** می‌گیرد.

---

# بخش ۱: Windows (۱۸ سؤال)

### ۱. تفاوت 4624 و 4625 و تشخیص Brute Force (ضریب ۵)
**مفهوم:** `4624` یعنی ورود موفق و `4625` یعنی ورود ناموفق. هر دو در کانال <span dir="ltr">Security</span> ثبت می‌شوند.

**جزئیات فنی:** فیلدهای کلیدی عبارت‌اند از `TargetUserName`، `LogonType`، `IpAddress`، `WorkstationName`، `Status` و `SubStatus`. `SubStatus` دلیل شکست را می‌گوید:
* `0xC000006A`: نام کاربری درست، پسورد غلط
* `0xC0000064`: کاربر وجود ندارد (نشانه حدس‌زدن نام کاربری)
* `0xC0000234`: حساب قفل است
* `0xC0000072`: حساب غیرفعال است

**دید <span dir="ltr">SOC</span>:** الگوها را از هم جدا می‌کنم:
* **<span dir="ltr">Brute Force</span>:** تعداد زیادی `4625` برای یک کاربر از یک یا چند <span dir="ltr">IP</span>
* **<span dir="ltr">Password Spray</span>:** یک پسورد روی کاربران زیاد، با تعداد تلاش کم برای هر کاربر (برای دور زدن <span dir="ltr">Lockout</span>)
* **<span dir="ltr">Credential Stuffing</span>:** کاربران متعدد با پسورد‌های لورفته

نکته مهم: تعداد `4625` به‌تنهایی اثبات حمله نیست؛ ممکن است سرویس با پسورد قدیمی، یا کاربر فراموش‌کار باشد. نشانه جدی‌تر **`4625`های پیاپی و سپس `4624` موفق از همان <span dir="ltr">IP</span>** است.

```text
event.code:4625 and winlog.event_data.IpAddress:"203.0.113.50"
event.code:(4625 or 4624) and source.ip:"203.0.113.50"   # مشاهده توالی شکست و موفقیت
```

**پاسخ مصاحبه:** «`4625` شکست و `4624` موفقیت است. برای <span dir="ltr">Brute Force</span> تعداد `4625` را به تفکیک <span dir="ltr">source IP</span> و کاربر در یک بازه زمانی می‌شمارم، <span dir="ltr">SubStatus</span> را می‌خوانم و اگر بعد از شکست‌ها `4624` موفق دیدم، آن را <span dir="ltr">Suspected Compromise</span> می‌دانم تا با <span dir="ltr">LogonType</span>، ساعت، <span dir="ltr">Geo</span> و فعالیت بعدی کاربر تأییدش کنم.»

### ۲. Logon Type 2، 3 و 10 (ضریب ۴)
**مفهوم:** <span dir="ltr">LogonType</span> در `4624`/`4625` نشان می‌دهد ورود از چه مسیری بوده است.

| Type | نام | معنا |
| :--- | :--- | :--- |
| `2` | <span dir="ltr">Interactive</span> | ورود فیزیکی با کیبورد پشت سیستم |
| `3` | <span dir="ltr">Network</span> | دسترسی شبکه‌ای (<span dir="ltr">SMB</span>، <span dir="ltr">Share</span>، `net use`) بدون جلسه تعاملی |
| `10` | <span dir="ltr">RemoteInteractive</span> | <span dir="ltr">RDP / Terminal Services</span> |

سایر <span dir="ltr">Type</span>ها: `5` سرویس، `7` <span dir="ltr">Unlock</span>، `9` <span dir="ltr">NewCredentials</span> (مثل `runas /netonly`)، `11` <span dir="ltr">CachedInteractive</span>.

**دید <span dir="ltr">SOC</span>:** <span dir="ltr">Type 10</span> از <span dir="ltr">IP</span> خارجی یا غیرمعمول مهم‌ترین است، چون یعنی کنترل کامل صفحه. <span dir="ltr">Type 3</span> هم برای <span dir="ltr">Lateral Movement</span> و <span dir="ltr">Password Spray</span> مهم است (یک حساب روی چندین هاست در زمان کوتاه). <span dir="ltr">Type 2</span> روی سروری که کسی فیزیکی کنارش نیست غیرعادی است.

**پاسخ مصاحبه:** «<span dir="ltr">Type 10</span> را برای ورود مشکوک مهم‌تر می‌دانم چون دسترسی تعاملی راه دور است، به‌خصوص اگر منبع آن خارج از سازمان باشد. <span dir="ltr">Type 3</span> را هم برای <span dir="ltr">Lateral Movement</span> بررسی می‌کنم.»

### ۳. Event ID 4688 (ضریب ۴)
**مفهوم:** ثبت ساخته شدن <span dir="ltr">Process</span> جدید (<span dir="ltr">Process Creation</span>). به‌صورت پیش‌فرض فعال نیست و باید <span dir="ltr">Audit Process Creation</span> فعال شود.

**جزئیات فنی:** فیلدها: `NewProcessName`، `ParentProcessName` (<span dir="ltr">Creator</span>)، `SubjectUserName`، `TokenElevationType` و **`CommandLine`** که فقط با فعال بودن <span dir="ltr">GPO</span> «Include command line in process creation events» پر می‌شود.

**دید <span dir="ltr">SOC</span>:** مهم‌ترین مورد، **رابطه <span dir="ltr">Parent-Child</span>** است:
* `winword.exe` ← `powershell.exe` (ماکرو)
* `w3wp.exe` ← `cmd.exe` (<span dir="ltr">Webshell</span>)
* `powershell.exe -enc ...` (دستور مبهم‌سازی‌شده)
* ابزارهای <span dir="ltr">Recon</span>: `whoami`، `net user`، `nltest`
* پروسس از مسیر `\Temp\` یا `\AppData\`

محدودیت: `4688` هش فایل و اتصال شبکه نمی‌دهد؛ برای آن‌ها <span dir="ltr">Sysmon</span> لازم است.

**پاسخ مصاحبه:** «`4688` می‌گوید چه کسی چه پروسسی را با چه <span dir="ltr">Command Line</span> و از کدام <span dir="ltr">Parent</span> اجرا کرده. <span dir="ltr">Parent-Child</span> غیرعادی مثل <span dir="ltr">Office</span> که <span dir="ltr">PowerShell</span> اجرا می‌کند نشانه مشکوک جدی است، اما اثبات با بررسی محتوای دستور و رفتار بعدی کامل می‌شود.»

### ۴. Services.msc (ضریب ۲)
**مفهوم:** کنسول گرافیکی مدیریت سرویس‌های ویندوز.  
**فنی:** در `services.msc` روی سرویس راست‌کلیک و <span dir="ltr">Stop/Restart</span>. از خط فرمان: `sc stop <name>`، `net stop/start <name>`، `Restart-Service <name>`. برای بررسی: `sc qc <name>` مسیر باینری و نوع <span dir="ltr">Start</span> را نشان می‌دهد.  
**SOC:** سرویس مشکوک: مسیر در <span dir="ltr">Temp</span>، نام شبیه سرویس‌های سیستمی، یا <span dir="ltr">Event ID</span> **`7045`** (نصب سرویس جدید در <span dir="ltr">System log</span>) که با <span dir="ltr">PsExec</span> و بدافزار دیده می‌شود. قبل از <span dir="ltr">Stop</span> یا <span dir="ltr">Delete</span>، مسیر باینری و هش را ثبت کنید.

### ۵. Task Manager و Resource Monitor (ضریب ۲)
**مفهوم:** <span dir="ltr">Task Manager</span> نمای سریع پروسس‌ها و مصرف <span dir="ltr">CPU/RAM</span> است. <span dir="ltr">Resource Monitor</span> (`resmon`) جزئیات عمیق‌تر دارد.  
**SOC:** <span dir="ltr">Resource Monitor</span> در تب <span dir="ltr">Network</span> نشان می‌دهد هر پروسس به کدام <span dir="ltr">IP</span> و پورت وصل است و کدام پورت‌ها <span dir="ltr">Listening</span> هستند. تب <span dir="ltr">CPU</span> هم <span dir="ltr">Handles</span> و <span dir="ltr">Modules</span> هر پروسس را نشان می‌دهد. برای بررسی اولیه مشکوک بودن یک پروسس از آن استفاده می‌کنم، هرچند ابزار حرفه‌ای‌تر <span dir="ltr">Process Explorer</span> و <span dir="ltr">TCPView</span> است.

### ۶. Active Directory و Domain Controller (ضریب ۴)
**مفهوم:** <span dir="ltr">AD</span> سرویس دایرکتوری مرکزی برای مدیریت کاربران، کامپیوترها، گروه‌ها و <span dir="ltr">Policy</span>ها است. <span dir="ltr">DC</span> سروری است که <span dir="ltr">AD</span> را میزبانی می‌کند و احراز هویت (<span dir="ltr">Kerberos</span>، <span dir="ltr">NTLM</span>، <span dir="ltr">LDAP</span>) را انجام می‌دهد.

**چرا هدف اصلی است:** دیتابیس `NTDS.dit` هش پسورد همه حساب‌ها را دارد. تسلط بر <span dir="ltr">DC</span> یعنی تسلط بر کل دامنه (<span dir="ltr">Domain Dominance</span>).

**حملات رایج:** <span dir="ltr">Kerberoasting</span> (<span dir="ltr">Event 4769</span> با نوع رمزنگاری <span dir="ltr">RC4</span>)، <span dir="ltr">DCSync</span> (<span dir="ltr">Event 4662</span> با درخواست <span dir="ltr">Replication</span> از غیر <span dir="ltr">DC</span>)، <span dir="ltr">Golden Ticket</span>، <span dir="ltr">Pass-the-Hash</span>، افزودن کاربر به <span dir="ltr">Domain Admins</span> (`4728`/`4732`/`4756`).

**SOC:** هر لاگین غیرعادی به <span dir="ltr">DC</span>، تغییر در گروه‌های <span dir="ltr">Privileged</span> و درخواست <span dir="ltr">Replication</span> از سیستمی که <span dir="ltr">DC</span> نیست، باید فوری بررسی شود.

**پاسخ مصاحبه:** «<span dir="ltr">AD</span> مرکز هویت سازمان است، پس مهاجم با <span dir="ltr">Credential Dumping</span> به دنبال آن می‌رود تا از یک سیستم به کل دامنه برسد. لاگ‌های <span dir="ltr">DC</span> اولویت مانیتورینگ من هستند.»

### ۷. Event ID 4740 Account Lockout (ضریب ۳)
**مفهوم:** حساب بعد از تعداد مشخصی پسورد اشتباه (طبق <span dir="ltr">Lockout Policy</span>) قفل شده است.  
**فنی:** این رویداد روی <span dir="ltr">DC</span> (به‌طور دقیق <span dir="ltr">PDC Emulator</span> یا <span dir="ltr">DC</span>ای که قفل را پردازش کرده) ثبت می‌شود. فیلد **`Caller Computer Name`** منبع قفل را نشان می‌دهد. سپس روی همان سیستم `4625`/`4776`/`4771` را بررسی می‌کنم تا پروسس یا سرویس عامل مشخص شود.  
**منابع رایج غیرمخرب:** سرویس یا <span dir="ltr">Scheduled Task</span> با پسورد قدیمی، موبایل با ایمیل ذخیره‌شده، <span dir="ltr">Mapped Drive</span>.  
**SOC:** اگر <span dir="ltr">Caller</span> یک سرور اینترنتی (مثلاً <span dir="ltr">Exchange/VPN</span>) باشد یا چند حساب از یک مبدأ قفل شده باشند، احتمال <span dir="ltr">Brute Force/Spray</span> بالاست.

### ۸. 4720 و 4726 (ضریب ۳)
**مفهوم:** `4720` ساخت حساب کاربری، `4726` حذف حساب است. مرتبط‌ها: `4722` فعال‌سازی، `4724` ریست پسورد، `4738` تغییر حساب، `4732` عضویت در گروه محلی (مثلاً <span dir="ltr">Administrators</span>).  
**چرا بررسی شود:** مهاجم برای <span dir="ltr">Persistence</span> یک حساب پشتی می‌سازد. الگوی خطرناک: **ساخت حساب ← افزودن به <span dir="ltr">Administrators</span> ← استفاده ← حذف** برای پاک کردن ردپا (`T1136`).  
**SOC:** بررسی می‌کنم چه کسی (`SubjectUserName`) و کِی ساخته؟ آیا <span dir="ltr">Change Ticket</span> دارد؟ ساعت غیرکاری؟ نام حساب شبیه حساب‌های سیستمی؟ ساخت حساب جدید به‌خودی‌خود مشکوک است، اما اثبات آن به زمینه سازمانی نیاز دارد.

### ۹. NTLM و Kerberos (ضریب ۳)
**<span dir="ltr">NTLM</span>:** پروتکل <span dir="ltr">Challenge-Response</span>؛ سرور <span dir="ltr">Challenge</span> می‌فرستد و کلاینت با هش پسورد پاسخ می‌دهد. پسورد خام نمی‌رود ولی هش قابل سوءاستفاده است (**<span dir="ltr">Pass-the-Hash، NTLM Relay</span>**). قدیمی‌تر و ضعیف‌تر است.  
**<span dir="ltr">Kerberos</span>:** مبتنی بر **<span dir="ltr">Ticket</span>** و شخص ثالث <span dir="ltr">KDC</span> روی <span dir="ltr">DC</span> (پورت `88`). کاربر <span dir="ltr">TGT</span> می‌گیرد و با آن برای هر سرویس <span dir="ltr">TGS</span> دریافت می‌کند. امن‌تر و پیش‌فرض دامنه است.  
**حملات:** <span dir="ltr">Kerberos</span>: <span dir="ltr">Kerberoasting</span>، <span dir="ltr">Golden/Silver Ticket</span>، <span dir="ltr">Pass-the-Ticket</span>. <span dir="ltr">NTLM</span>: <span dir="ltr">PtH</span>، <span dir="ltr">Relay</span>.  
**لاگ:** `4768` (<span dir="ltr">TGT</span>)، `4769` (<span dir="ltr">TGS</span>)، `4771` (شکست <span dir="ltr">Pre-Auth</span>)، `4776` (اعتبارسنجی <span dir="ltr">NTLM</span>).  
**SOC:** ورود <span dir="ltr">NTLM</span> در محیطی که باید <span dir="ltr">Kerberos</span> باشد (مثلاً با <span dir="ltr">IP</span> به‌جای نام) نشانه بالقوه <span dir="ltr">PtH</span> است و مدرک قطعی نیست.

### ۱۰. Sysmon (ضریب ۳)
**مفهوم:** ابزار رایگان <span dir="ltr">Sysinternals</span> که به‌صورت سرویس و درایور، رفتار سیستم را با جزئیات بالا در `Microsoft-Windows-Sysmon/Operational` ثبت می‌کند.

| Event ID | محتوا |
| :--- | :--- |
| `1` | <span dir="ltr">Process Create</span> با **هش**، <span dir="ltr">Parent</span> و <span dir="ltr">CommandLine</span> |
| `3` | اتصال شبکه (<span dir="ltr">IP/Port</span> پروسس) |
| `7` | <span dir="ltr">Image Load (DLL)</span> |
| `8` | <span dir="ltr">CreateRemoteThread (Injection)</span> |
| `10` | <span dir="ltr">ProcessAccess</span> (مثلاً دسترسی به <span dir="ltr">LSASS</span>) |
| `11` | ساخت فایل |
| `13` | تغییر <span dir="ltr">Registry</span> |
| `22` | <span dir="ltr">DNS Query</span> |

**مزیت نسبت به لاگ پیش‌فرض:** هش، اتصال شبکه هر پروسس، <span dir="ltr">DNS</span> و <span dir="ltr">Injection</span> که در <span dir="ltr">Security log</span> نیست. کیفیت به فایل <span dir="ltr">Config</span> وابسته است (مثل <span dir="ltr">SwiftOnSecurity</span> یا <span dir="ltr">Olaf Hartong</span>).

### ۱۱. PowerShell Script Block Logging (4104) (ضریب ۳)
**مفهوم:** رویداد `4104` در `Microsoft-Windows-PowerShell/Operational`، متن اسکریپت را **بعد از <span dir="ltr">Deobfuscation</span>** (یعنی همان چه اجرا می‌شود) ثبت می‌کند. باید با <span dir="ltr">GPO</span> فعال شود.  
**اهمیت:** مهاجمان از <span dir="ltr">Base64</span> و <span dir="ltr">Obfuscation</span> استفاده می‌کنند، اما `4104` کد نهایی را نشان می‌دهد (مکمل: `4103` <span dir="ltr">Module Logging</span> و `4688`/`Sysmon 1`).  
**الگوهای مشکوک:** `-enc`، `IEX`، `DownloadString`، `FromBase64String`، `Invoke-Mimikatz`، `Net.WebClient`، `AmsiUtils` (دور زدن <span dir="ltr">AMSI</span>).  
**SOC:** وجود این کلمات مشکوک است. مدیران سیستم هم از <span dir="ltr">PowerShell</span> استفاده می‌کنند، پس با کاربر، میزبان و رفتار بعدی مقایسه می‌کنم.

### ۱۲. Event ID 1102 (ضریب ۳)
**مفهوم:** **<span dir="ltr">Security Event Log</span> پاک شده است** (معادل <span dir="ltr">System log</span>: <span dir="ltr">Event 104</span>). فیلد `SubjectUserName` مشخص می‌کند چه کسی پاکش کرده.  
**اهمیت:** تکنیک `T1070.001` (<span dir="ltr">Indicator Removal</span>). مهاجم بعد از نفوذ برای مخفی کردن ردپا لاگ را پاک می‌کند.  
**دید <span dir="ltr">SOC</span>:** هشدار جدی و <span dir="ltr">Alert</span> با اولویت بالا است، اما اثبات حمله نیست؛ ممکن است ادمین هنگام <span dir="ltr">Maintenance</span> پاک کرده باشد. بررسی: چه کسی، <span dir="ltr">Change Ticket</span>، چه رویدادهایی درست قبل از آن ثبت شده؟ چون لاگ‌ها به <span dir="ltr">SIEM</span> ارسال شده‌اند، نسخه قبل از پاک شدن را آنجا می‌بینم. این دلیل اهمیت <span dir="ltr">Log Forwarding</span> است.

### ۱۳. SMB و پورت 445 (ضریب ۳)
**مفهوم:** <span dir="ltr">SMB</span> پروتکل اشتراک فایل، پرینتر و <span dir="ltr">Named Pipe</span> است و روی `TCP/445` کار می‌کند.  
**<span dir="ltr">Lateral Movement</span>:** ابزارهایی مثل <span dir="ltr">PsExec</span> (کپی روی `ADMIN$` و ساخت سرویس)، `wmiexec/smbexec`، <span dir="ltr">Pass-the-Hash</span> و گسترش باج‌افزار (<span dir="ltr">EternalBlue/WannaCry</span>) از <span dir="ltr">SMB</span> استفاده می‌کنند.  
**لاگ‌ها:** `4624` <span dir="ltr">Type 3</span>، `5140`/`5145` (دسترسی <span dir="ltr">Share</span>)، `7045` (سرویس `PSEXESVC`)، `4648` (<span dir="ltr">Credential</span> صریح).  
**SOC:** ترافیک `445` از **ورکستیشن به ورکستیشن** یا از یک میزبان به تعداد زیادی میزبان غیرعادی و مشکوک است. همچنین `445` رو به اینترنت باید بسته باشد.

### ۱۴. Windows Defender یک Malware را Detect کرد (ضریب ۳)
**مرحله ۱: درک رویداد.** <span dir="ltr">Event 1116</span> (<span dir="ltr">Detect</span>) و `1117` (اقدام موفق)، یا `1118`/`1119` (شکست). مشخص کنید: نام تهدید، مسیر، هش، کاربر، و آیا **<span dir="ltr">Quarantine/Remove</span>** شده یا نه.  
**مرحله ۲: تعیین دامنه.** فایل چطور آمد (دانلود، ایمیل، <span dir="ltr">USB</span>)؟ آیا **اجرا شده** (`4688`/`Sysmon 1`)؟ اتصال شبکه، <span dir="ltr">Persistence</span> (<span dir="ltr">Run key</span>، <span dir="ltr">Scheduled Task</span>)؟  
**مرحله ۳: اقدام.**
* اگر فقط <span dir="ltr">Block</span> شد و اجرا نشد: ثبت و <span dir="ltr">Monitor</span>
* اگر اجرا شده، <span dir="ltr">Remediation</span> ناموفق بود یا رفتار پس از آن مشکوک است: **<span dir="ltr">Isolate</span>** از شبکه و <span dir="ltr">Escalate</span>
* هش را در <span dir="ltr">VirusTotal/TI</span> بررسی و در <span dir="ltr">EDR</span> روی کل <span dir="ltr">Fleet</span> جستجو کنم
* در صورت <span dir="ltr">Credential Theft</span>، ریست پسورد

**نکته:** <span dir="ltr">Detect</span> شدن یعنی هشدار؛ تعیین اینکه حمله موفق بوده نیازمند شواهد اجرا و اثرات بعدی است.

### ۱۵. tasklist و netstat -ano (ضریب ۳)
```cmd
tasklist /v /svc
netstat -ano
tasklist /fi "PID eq 4412"
```
`netstat -ano` اتصال‌ها را با **<span dir="ltr">PID</span>** نشان می‌دهد؛ `tasklist` آن <span dir="ltr">PID</span> را به نام پروسس وصل می‌کند. با `netstat -anob` (<span dir="ltr">Admin</span>) نام باینری هم می‌آید.  
**نشانه‌های مشکوک:** پروسس در <span dir="ltr">Temp/AppData</span> با اتصال <span dir="ltr">Established</span> به <span dir="ltr">IP</span> خارجی ناشناس، پورت‌های غیرمعمول (`4444`)، `svchost.exe` بدون `-k`، یا <span dir="ltr">Listening</span> روی پورت غیرعادی.  
**محدودیت:** این‌ها نمای لحظه‌ای هستند و <span dir="ltr">Rootkit</span> می‌تواند مخفی شود. برای شواهد پایدارتر از <span dir="ltr">Sysmon 3</span> و <span dir="ltr">EDR</span> استفاده می‌کنم.

### ۱۶. Group Policy (ضریب ۲)
**مفهوم:** مدیریت متمرکز تنظیمات کاربران و کامپیوترها در دامنه.  
**کاربرد امنیتی:** <span dir="ltr">Password/Lockout Policy</span>، فعال‌سازی <span dir="ltr">Audit Policy</span> و <span dir="ltr">Command-line Logging</span>، فعال‌سازی <span dir="ltr">PowerShell Block Logging</span>، غیرفعال کردن <span dir="ltr">USB Storage</span>، <span dir="ltr">AppLocker/WDAC</span>، تنظیمات <span dir="ltr">Firewall</span>، غیرفعال کردن <span dir="ltr">SMBv1</span>.  
**مثال:** <span dir="ltr">GPO</span> که <span dir="ltr">Lockout</span> را روی ۵ تلاش و ۳۰ دقیقه تنظیم می‌کند. ابزار: `gpupdate /force` و `gpresult /r`. تغییر غیرمجاز <span dir="ltr">GPO</span> (<span dir="ltr">Event 5136</span>) هم یک نشانه خطر است.

### ۱۷. سه کانال Event Viewer (ضریب ۲)
* **<span dir="ltr">Application</span>:** خطا و رویداد برنامه‌ها (<span dir="ltr">SQL</span>، <span dir="ltr">IIS</span>، آنتی‌ویروس‌های ثالث).
* **<span dir="ltr">System</span>:** رویداد سیستم‌عامل، درایور و سرویس‌ها (`7045` نصب سرویس، `7036` تغییر وضعیت، `104` پاک شدن <span dir="ltr">System log</span>، `6005`/`6006` شروع/توقف <span dir="ltr">Event Log</span>).
* **<span dir="ltr">Security</span>:** رویدادهای <span dir="ltr">Audit</span> (احراز هویت، دسترسی، تغییر <span dir="ltr">Policy</span>): `4624`، `4625`، `4688`، `4720`، `1102`.

کانال‌های دیگر: <span dir="ltr">Sysmon</span>، <span dir="ltr">PowerShell Operational</span>، <span dir="ltr">Windows Defender</span>، <span dir="ltr">Task Scheduler</span>.

### ۱۸. Local Administrator و Least Privilege (ضریب ۲)
**ریسک:** حساب <span dir="ltr">Admin</span> کنترل کامل دارد: نصب نرم‌افزار، تغییر <span dir="ltr">Policy</span>، دسترسی به حافظه و <span dir="ltr">Dump</span> کردن <span dir="ltr">Credential</span>. اگر پسورد <span dir="ltr">Local Admin</span> روی همه سیستم‌ها یکسان باشد، یک هش لورفته (<span dir="ltr">Pass-the-Hash</span>) برای حرکت جانبی کافی است. راه‌حل: **<span dir="ltr">LAPS</span>** و غیرفعال یا <span dir="ltr">Rename</span> کردن <span dir="ltr">Administrator</span> پیش‌فرض.  
**<span dir="ltr">Principle of Least Privilege</span>:** هر کاربر/سرویس فقط حداقل دسترسی لازم برای انجام کار را داشته باشد؛ در نتیجه سطح آسیب یک حساب نفوذ‌شده کوچک می‌شود. ابزار: <span dir="ltr">Just-in-Time Access</span>، حساب <span dir="ltr">Admin</span> جدا از حساب روزمره، <span dir="ltr">Tiered Admin Model</span>.

---

# بخش ۲: Linux (۱۸ سؤال)

### ۱. auth.log / secure و Login ناموفق SSH (ضریب ۵)
**مفهوم:** در <span dir="ltr">Debian/Ubuntu</span> مسیر `/var/log/auth.log` و در <span dir="ltr">RHEL/CentOS</span> مسیر `/var/log/secure` است. احراز هویت (`sshd`، `sudo`، `su`، `PAM`، `cron session`) در آن ثبت می‌شود.

**الگوهای کلیدی:**
* `Failed password for <user> from <IP> port <N> ssh2` ← پسورد اشتباه
* `Failed password for invalid user admin ...` ← کاربر وجود ندارد (حدس نام کاربری)
* `Accepted password` / `Accepted publickey for ...` ← ورود موفق
* `Invalid user`, `Connection closed by authenticating user`

```bash
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head
grep "Accepted" /var/log/auth.log | grep "203.0.113.50"
zgrep "Failed password" /var/log/auth.log*.gz     # لاگ‌های Rotate شده
```

**دید <span dir="ltr">SOC</span>:** تعداد زیادی <span dir="ltr">Failed</span> از یک <span dir="ltr">IP</span> یعنی <span dir="ltr">Brute Force</span> مشکوک. اگر **بعد از آن‌ها یک <span dir="ltr">Accepted</span> از همان <span dir="ltr">IP</span>** دیدم، یعنی احتمال <span dir="ltr">Compromise</span> جدی است. بعد باید ببینم آن کاربر چه کاری کرد (`last`، `.bash_history`، `sudo`).  
**پاسخ مصاحبه:** «<span dir="ltr">Failed password</span>‌ها را به تفکیک <span dir="ltr">IP</span> می‌شمارم و بررسی می‌کنم آیا بعدشان <span dir="ltr">Accepted</span> داریم. <span dir="ltr">Failed</span> زیاد نشانه است، <span dir="ltr">Accepted</span> بعد از آن‌ها قوی‌ترین شاهد برای ورود موفق مهاجم است.»

### ۲. دستور grep (ضریب ۲)
جستجوی الگو در متن.
```bash
grep "192.168.1.10" /var/log/auth.log           # یافتن یک IP
grep -w "10.1.1.5" file                         # -w: جلوگیری از تطابق با 10.1.1.50
grep -rn "10.1.1.5" /var/log/                   # جستجوی بازگشتی با شماره خط
grep -c "Failed" auth.log                       # شمارش
grep -E "Failed|Invalid" auth.log               # چند الگو
grep -v "CRON" syslog                           # حذف نویز
```
در <span dir="ltr">SOC</span> معمولاً با `awk | sort | uniq -c | sort -nr` ترکیب می‌شود تا پرتکرارترین <span dir="ltr">IP</span>ها استخراج شوند.

### ۳. Cron Job و Persistence (ضریب ۴)
**مفهوم:** زمان‌بندی اجرای دستورها. مهاجم برای ماندگاری (`T1053.003`) یک <span dir="ltr">Job</span> می‌گذارد که مثلاً هر دقیقه <span dir="ltr">Reverse Shell</span> یا دانلود بدافزار را اجرا کند.

**مسیرهای بررسی:**
```bash
crontab -l ; sudo crontab -l -u <user>        # Crontab هر کاربر
cat /etc/crontab
ls -la /etc/cron.d/ /etc/cron.hourly/ /etc/cron.daily/ /etc/cron.weekly/
ls -la /var/spool/cron/crontabs/               # Debian (در RHEL: /var/spool/cron/)
systemctl list-timers --all                    # جایگزین مدرن: systemd timers
grep CRON /var/log/syslog                      # سابقه اجرا
```
**نشانه‌های مشکوک:** `curl|wget ... | bash`، اجرای از `/tmp` یا `/dev/shm`، <span dir="ltr">Base64</span> در دستور، `@reboot`، اتصال `/dev/tcp/`، <span dir="ltr">Job</span> متعلق به کاربر سرویس یا <span dir="ltr">Job</span> با زمان‌بندی `* * * * *`، و فایل‌هایی که تاریخ تغییرشان نزدیک زمان حادثه است.  
**نکته:** وجود <span dir="ltr">Cron Job</span> سالم عادی است؛ مشکوک بودن از محتوا و منبع آن می‌آید.

### ۴. kill و kill -9 (ضریب ۲)
`kill PID` سیگنال **<span dir="ltr">SIGTERM (15)</span>** می‌فرستد؛ پروسس می‌تواند آن را بگیرد و تمیز خاتمه یابد. `kill -9` سیگنال **<span dir="ltr">SIGKILL</span>** است؛ قابل گرفتن یا نادیده‌گرفتن نیست و هسته فوری پروسس را می‌کشد (بدون <span dir="ltr">Cleanup</span>).  
**دید <span dir="ltr">SOC</span>:** قبل از کشتن پروسس مشکوک شواهد را حفظ می‌کنم: `ls -l /proc/<PID>/exe`، `cat /proc/<PID>/cmdline`، `lsof -p <PID>`. بعد از `kill`، حافظه از دست می‌رود. اگر امکان دارد اول سیستم را ایزوله می‌کنم. همچنین بدافزار با <span dir="ltr">Persistence</span> دوباره اجرا می‌شود، پس `kill` به‌تنهایی کافی نیست.

### ۵. su و sudo (ضریب ۳)
* **<span dir="ltr">su</span>:** تغییر به کاربر دیگر (پیش‌فرض `root`) با **پسورد کاربر هدف**.
* **<span dir="ltr">sudo</span>:** اجرای یک دستور با دسترسی بالا طبق `/etc/sudoers`، با **پسورد خود کاربر** (یا بدون پسورد با `NOPASSWD`)، با کنترل دقیق‌تر و ثبت هر دستور.

**لاگ:** هر دو در `auth.log`/`secure`. `sudo` هر دستور را با `USER=`، `PWD=` و `COMMAND=` ثبت می‌کند. همچنین `journalctl _COMM=sudo`.  
**SOC:** `sudo -l` توسط یک کاربر عادی بعد از ورود، `NOPASSWD:ALL` در `sudoers`، و `su -` ناگهانی به `root`، نشانه <span dir="ltr">Privilege Escalation</span> است. اثبات با دستورهای بعدی اجراشده انجام می‌شود.

### ۶. Permission عددی 755 و 777 (ضریب ۳)
عدد سه‌رقمی برای <span dir="ltr">Owner/Group/Others</span> است: `r=4`، `w=2`، `x=1`.
* **`755`** = `rwxr-xr-x` ← مالک همه‌کار، بقیه فقط خواندن و اجرا
* **`777`** = `rwxrwxrwx` ← همه می‌توانند بخوانند، بنویسند و اجرا کنند

**خطر `777`:** هر کاربر یا پروسس (مثلاً <span dir="ltr">Web Server</span> نفوذ‌شده) می‌تواند فایل اسکریپت یا باینری را عوض کند؛ در پوشه وب یعنی آپلود <span dir="ltr">Webshell</span> و در اسکریپتی که `root` اجرا می‌کند یعنی <span dir="ltr">Privilege Escalation</span>.
```bash
find / -type f -perm -0002 2>/dev/null     # فایل‌های قابل‌نوشتن برای همه
```

### ۷. SUID (ضریب ۳)
**مفهوم:** بیت `s` در <span dir="ltr">permission</span> (مثل `-rwsr-xr-x`، عددی `4000`). فایل با دسترسی **مالک فایل** (اغلب `root`) اجرا می‌شود، نه کاربر اجراکننده. مثال‌های سالم: `passwd`، `sudo`، `su`، `ping`.  
**چرا خطرناک:** <span dir="ltr">SUID</span> روی باینری‌هایی مثل `find`، `vim`، `bash`، `cp` یا `nmap` (قدیمی) اجازه گرفتن <span dir="ltr">Shell</span> روت می‌دهد (مرجع: <span dir="ltr">GTFOBins</span>). مهاجم هم می‌تواند خودش `chmod u+s /bin/bash` بزند برای <span dir="ltr">Persistence</span>.
```bash
find / -perm -4000 -type f 2>/dev/null
```
**SOC:** <span dir="ltr">SUID</span> در `/tmp`، `/home` یا روی باینری غیرمعمول، و تغییر اخیر آن مشکوک است. مقایسه با <span dir="ltr">Baseline</span> سیستم لازم است.

### ۸. /etc/passwd و /etc/shadow (ضریب ۳)
* **`passwd`:** لیست حساب‌ها با ۷ فیلد: `user:x:UID:GID:comment:home:shell`. برای همه قابل‌خواندن است. `x` یعنی هش در `shadow` است.
* **`shadow`:** هش پسورد (`$6$` = <span dir="ltr">SHA-512</span>، `$y$` = <span dir="ltr">yescrypt</span>) و زمان انقضا؛ فقط `root` می‌تواند بخواند.

**نشانه‌های حمله:**
```bash
awk -F: '($3==0){print $1}' /etc/passwd          # بیش از یک حساب UID=0؟
grep -v "nologin\|false" /etc/passwd             # حساب سرویس با Shell تعاملی
ls -l /etc/passwd /etc/shadow                    # تغییر زمان اخیر
```
خواندن `shadow` توسط مهاجم یعنی <span dir="ltr">Cracking</span> آفلاین هش‌ها. تغییر ناگهانی هر دو فایل یا افزودن کاربر جدید باید بررسی شود.

### ۹. ps و ss (ضریب ۳)
```bash
ps aux --forest                 # پروسس‌ها و درخت Parent/Child
ps -ef | grep -v "\["           # حذف Kernel threads
ss -tulnp                       # پورت‌های Listening و پروسس
ss -tnp state established       # اتصال‌های برقرار
ls -l /proc/<PID>/exe           # مسیر واقعی باینری
lsof -i -P -n
```
**نشانه‌های مشکوک:** پروسس از `/tmp` یا `/dev/shm`، باینری `(deleted)` (حذف از دیسک ولی در حافظه)، `bash`/`sh` با اتصال شبکه‌ای (<span dir="ltr">Reverse Shell</span>)، <span dir="ltr">Listening</span> روی پورت غیرمعمول، پروسس با نام شبیه سیستمی مثل `[kworker]` ولی در مسیر کاربر.  
`ss` جایگزین مدرن `netstat` است.

### ۱۰. last و lastb (ضریب ۳)
* `last` ← خواندن `/var/log/wtmp`: تاریخچه ورود موفق، <span dir="ltr">Reboot</span> و زمان‌ها (`last -i` نمایش <span dir="ltr">IP</span>).
* `lastb` ← خواندن `/var/log/btmp`: **ورودهای ناموفق** (نیاز به `root`).
* `lastlog` آخرین لاگین هر کاربر.

**SOC:** ورود موفق از <span dir="ltr">IP</span> خارجی یا در ساعت غیرمعمول، حساب سرویس که <span dir="ltr">Login</span> تعاملی دارد، و ورودهای ناموفق پرتکرار. هشدار: مهاجم می‌تواند `wtmp`/`btmp` را دستکاری کند؛ پس با `auth.log` و لاگ‌های <span dir="ltr">SIEM</span> تطبیق می‌دهم.

### ۱۱. find برای فایل‌های ۲۴ ساعت اخیر (ضریب ۳)
```bash
find / -type f -mtime -1 2>/dev/null                  # تغییر در ۲۴ ساعت
find / -type f -mmin -60 2>/dev/null                  # ۶۰ دقیقه
find /var/www -type f -newermt "2026-12-10 20:00" 2>/dev/null
find / -type f -ctime -1 2>/dev/null                  # تغییر Metadata
find / -xdev -user www-data -type f -mtime -1 2>/dev/null
```
`mtime` محتوا، `ctime` تغییر <span dir="ltr">Metadata/Permission</span> را نشان می‌دهد. مهاجم می‌تواند `mtime` را با `touch` جعل کند (<span dir="ltr">Timestomping</span>)، پس `ctime` را هم نگاه می‌کنم. برای <span dir="ltr">Webshell</span> پوشه وب و `/tmp` اولویت دارند.

### ۱۲. journalctl (ضریب ۲)
ابزار خواندن لاگ‌های **<span dir="ltr">systemd-journald</span>**.
```bash
journalctl -u ssh --since "1 hour ago"        # سرویس مشخص (در RHEL: sshd)
journalctl -u nginx -f                        # دنبال کردن زنده
journalctl -p err -b                          # خطاها از بوت فعلی
journalctl _COMM=sudo --since today
journalctl --since "2026-12-10 20:00" --until "2026-12-10 21:00"
```

### ۱۳. شناسایی و توقف سرویس مشکوک با systemctl (ضریب ۲)
```bash
systemctl list-units --type=service --state=running
systemctl list-unit-files --state=enabled
systemctl status <svc>
systemctl cat <svc>                  # مشاهده ExecStart
systemctl stop <svc> ; systemctl disable <svc>
```
مشکوک: `ExecStart` به مسیر <span dir="ltr">Temp</span> یا اسکریپت ناشناس، <span dir="ltr">Unit</span> جدید در `/etc/systemd/system/` یا `~/.config/systemd/user/`، نام شبیه سرویس سیستمی. قبل از حذف، فایل <span dir="ltr">Unit</span> و باینری و هش را برای <span dir="ltr">Evidence</span> ذخیره می‌کنم. این تکنیک <span dir="ltr">Persistence</span> با نام `T1543.002` است.

### ۱۴. .bash_history (ضریب ۲)
هر کاربر فایل `~/.bash_history` دارد که دستورهای وارد‌شده در <span dir="ltr">Shell</span> تعاملی را نگه می‌دارد (در زمان خروج <span dir="ltr">Session</span> نوشته می‌شود؛ با `HISTTIMEFORMAT` زمان هم ثبت می‌شود).  
**چرا مهاجم پاک می‌کند:** برای حذف ردپا (`T1070.003`): `history -c`، `unset HISTFILE`، `HISTFILE=/dev/null` یا `ln -sf /dev/null ~/.bash_history`.  
**دید <span dir="ltr">SOC</span>:** فایل خالی/صفر بایت یا لینک به `/dev/null` برای حساب فعال مشکوک است. محدودیت: دستورهای غیرتعاملی ثبت نمی‌شوند؛ برای پوشش بهتر `auditd` یا <span dir="ltr">Sysmon for Linux</span> و ارسال به <span dir="ltr">SIEM</span> لازم است.

### ۱۵. SSH با کلید و با پسورد (ضریب ۲)
**پسورد:** سرور پسورد را اعتبارسنجی می‌کند؛ در معرض <span dir="ltr">Brute Force</span> و <span dir="ltr">Credential Stuffing</span>.  
**کلید:** رمزنگاری نامتقارن؛ کلید خصوصی روی کلاینت می‌ماند و فقط کلید عمومی در `~/.ssh/authorized_keys` سرور است. بسیار مقاوم‌تر در برابر <span dir="ltr">Brute Force</span>. امن‌تر است، به‌خصوص با <span dir="ltr">Passphrase</span>.  
**نکته <span dir="ltr">SOC</span>:** مهاجم بعد از نفوذ کلید خودش را به `authorized_keys` اضافه می‌کند (`T1098.004`). لاگ: `Accepted publickey for user ... SHA256:<fingerprint>` را با <span dir="ltr">Fingerprint</span>های شناخته‌شده مقایسه می‌کنم. تنظیمات توصیه‌شده: `PasswordAuthentication no`، `PermitRootLogin no`، `fail2ban`.

### ۱۶. tail -f (ضریب ۲)
```bash
tail -f /var/log/auth.log
tail -F /var/log/auth.log                        # با Log Rotation هم ادامه می‌دهد
tail -f /var/log/nginx/access.log | grep --line-buffered "POST /login"
tail -n 100 file
```
**کاربرد:** مشاهده زنده حمله در حال انجام، تست اینکه <span dir="ltr">Rule/Config</span> جدید لاگ می‌سازد، و تأیید اینکه بعد از <span dir="ltr">Remediation</span> حمله ادامه ندارد.

### ۱۷. بررسی Patch و آپدیت (ضریب ۲)
```bash
# Debian/Ubuntu
apt list --upgradable ; apt-get -s upgrade | grep -i security
cat /var/log/apt/history.log
# RHEL/CentOS
dnf check-update ; dnf updateinfo list security
needs-restarting -r
uname -r        # کرنل در حال اجرا (مقایسه با نصب‌شده)
```
سپس نسخه‌ها را با <span dir="ltr">CVE</span>ها مقایسه می‌کنم یا با <span dir="ltr">Nessus/OpenVAS</span> اسکن می‌کنم. اولویت با سرویس‌های در معرض اینترنت و آسیب‌پذیری‌های <span dir="ltr">Exploit</span>‌شده در طبیعت (<span dir="ltr">CISA KEV</span>).

### ۱۸. فایل‌های مخفی (ضریب ۲)
در لینوکس هر فایل یا پوشه‌ای که نامش با `.` شروع شود در `ls` معمولی دیده نمی‌شود (`ls -la` نشان می‌دهد). مهاجمان از آن برای پنهان‌کردن <span dir="ltr">Payload</span>، <span dir="ltr">Backdoor</span> و ابزار (نام‌هایی مثل `.x`, `...` یا `. ` با فاصله) در `/tmp`، `/dev/shm` و `/var/tmp` استفاده می‌کنند.
```bash
find / -name ".*" -type f -mtime -7 2>/dev/null | grep -v "/home/.*/\.\(cache\|config\)"
```
خود فایل مخفی طبیعی است (مثل `.bashrc`، `.ssh`)؛ مشکوک بودن به مکان، زمان ایجاد و محتوا بستگی دارد. `.bashrc` و `.profile` دستکاری‌شده هم <span dir="ltr">Persistence</span> هستند.

---

# بخش ۳: Network (۱۸ سؤال)

### ۱. TCP 3-Way Handshake و Flagها (ضریب ۴)
**مراحل:** `SYN` ← `SYN-ACK` ← `ACK`، سپس ارتباط برقرار می‌شود.
* **<span dir="ltr">SYN</span>:** درخواست شروع اتصال
* **<span dir="ltr">ACK</span>:** تأیید دریافت
* **<span dir="ltr">RST</span>:** قطع فوری یا رد اتصال (پورت بسته یا اتصال نامعتبر)
* **<span dir="ltr">FIN</span>:** خاتمه مرتب اتصال

**دید <span dir="ltr">SOC</span>:** با لاگ فایروال و <span dir="ltr">Wireshark</span>، الگو را می‌خوانم:
* `SYN` بدون `ACK` نهایی ← <span dir="ltr">Half-open</span>؛ <span dir="ltr">Port Scan</span> یا <span dir="ltr">SYN Flood</span>
* `SYN-ACK` پیاپی بدون ادامه ← پورت باز، اسکن
* `RST` پاسخی برای پورت بسته؛ تعداد زیاد `RST` از یک هدف نشان می‌دهد چند پورت بسته اسکن شده‌اند

```text
tcp.flags.syn==1 && tcp.flags.ack==0       # فیلتر Wireshark برای SYN اولیه
```

### ۲. الگوی Port Scan در لاگ (ضریب ۴)
**الگوها:**
* **<span dir="ltr">Vertical Scan</span>:** یک <span dir="ltr">Source</span> به **پورت‌های متعدد** یک <span dir="ltr">Destination</span>
* **<span dir="ltr">Horizontal Scan/Sweep</span>:** یک <span dir="ltr">Source</span> به **یک پورت** روی <span dir="ltr">IP</span>های متعدد (مثلاً `445` یا `3389` روی کل <span dir="ltr">Subnet</span>)
* ویژگی‌ها: بازه زمانی کوتاه، پورت‌های متوالی، بسته‌های کوچک، بیشتر <span dir="ltr">Deny/RST</span>، تعداد <span dir="ltr">Destination Port</span> یکتا زیاد

```text
# مفهوم Query در ELK: برای هر source.ip تعداد destination.port یکتا در ۵ دقیقه > آستانه (مثلاً ۲۰)
```
**اثبات یا شک؟** <span dir="ltr">Port Scan</span> به‌تنهایی «نشانه <span dir="ltr">Recon</span>» است نه نفوذ موفق. باید ببینم <span dir="ltr">Scanner</span> مجاز است (<span dir="ltr">Nessus/Qualys</span> سازمان در <span dir="ltr">Whitelist</span>) و آیا بعدش اتصال موفق به پورت باز، <span dir="ltr">Login</span> یا <span dir="ltr">Exploit</span> رخ داده است. اسکن از داخل شبکه خطرناک‌تر از اینترنت است، چون سیستم داخلی احتمالاً آلوده شده.

### ۳. Switch و Router (ضریب ۲)
**<span dir="ltr">Switch</span>** در لایه ۲ با **<span dir="ltr">MAC Address</span>** و جدول <span dir="ltr">CAM</span> فریم‌ها را درون یک شبکه محلی (<span dir="ltr">VLAN</span>) جابه‌جا می‌کند. **<span dir="ltr">Router</span>** در لایه ۳ با **<span dir="ltr">IP Address</span>** و جدول <span dir="ltr">Routing</span> بسته‌ها را **بین شبکه‌های مختلف** مسیریابی می‌کند. <span dir="ltr">Switch</span> لایه ۳ هر دو قابلیت را دارد. در <span dir="ltr">SOC</span>، لاگ <span dir="ltr">Router/Firewall</span> ترافیک بین‌شبکه‌ای را نشان می‌دهد، اما ترافیک داخل یک <span dir="ltr">VLAN</span> اغلب دیده نمی‌شود.

### ۴. DNS (ضریب ۲)
نام دامنه را به <span dir="ltr">IP</span> ترجمه می‌کند (`UDP/TCP 53`). رکوردها: `A`، `AAAA`، `CNAME`، `MX`، `TXT`، `NS`، `PTR`.  
**SOC:** <span dir="ltr">DNS</span> محل خوبی برای شکار تهدید است: دامنه‌های <span dir="ltr">DGA</span> (نام تصادفی)، **<span dir="ltr">DNS Tunneling</span>** (<span dir="ltr">Query</span>های طولانی/<span dir="ltr">TXT</span> با <span dir="ltr">Entropy</span> بالا)، <span dir="ltr">Beaconing</span> با فاصله زمانی ثابت، دامنه‌های تازه‌ثبت‌شده. منبع داده: لاگ <span dir="ltr">DNS Server</span>، <span dir="ltr">Sysmon 22</span> و <span dir="ltr">Proxy</span>.

### ۵. پورت‌های 21، 22، 23، 25 و 3389 (ضریب ۴)
| پورت | سرویس | ریسک |
| :--- | :--- | :--- |
| `21` | <span dir="ltr">FTP</span> | متن ساده (پسورد قابل‌شنود)، <span dir="ltr">Anonymous Login</span>، <span dir="ltr">Brute Force</span> |
| `22` | <span dir="ltr">SSH</span> | امن ولی هدف <span dir="ltr">Brute Force</span>؛ مسیر <span dir="ltr">Lateral Movement</span> و <span dir="ltr">Tunneling</span> |
| `23` | <span dir="ltr">Telnet</span> | کاملاً متن ساده؛ نباید استفاده شود؛ هدف <span dir="ltr">Botnet</span>هایی مثل <span dir="ltr">Mirai</span> |
| `25` | <span dir="ltr">SMTP</span> | ارسال ایمیل؛ <span dir="ltr">Open Relay</span> و سوءاستفاده <span dir="ltr">Spam/Phishing</span>؛ خروجی `25` از ورکستیشن مشکوک است |
| `3389` | <span dir="ltr">RDP</span> | هدف شماره یک <span dir="ltr">Brute Force</span> و ورود <span dir="ltr">Ransomware</span>؛ آسیب‌پذیری‌هایی مثل <span dir="ltr">BlueKeep</span> |

اگر هر کدام از اینترنت به داخل باز باشند یا ترافیکشان در جای غیرمنتظره ظاهر شود، باید بررسی شود.

### ۶. TCP و UDP (ضریب ۳)
* **<span dir="ltr">TCP</span>:** اتصال‌گرا، <span dir="ltr">Handshake</span>، تضمین تحویل، ترتیب و کنترل ازدحام. مثال: <span dir="ltr">HTTP/HTTPS</span>، <span dir="ltr">SSH</span>، <span dir="ltr">SMTP</span>.
* **<span dir="ltr">UDP</span>:** بدون اتصال، سریع‌تر و سبک‌تر، بدون تضمین تحویل. مثال: <span dir="ltr">DNS</span>، <span dir="ltr">DHCP</span>، <span dir="ltr">NTP</span>، <span dir="ltr">Syslog</span>، <span dir="ltr">SNMP</span>.

**SOC:** <span dir="ltr">UDP</span> به دلیل نداشتن <span dir="ltr">Handshake</span> **قابل جعل** (<span dir="ltr">Spoofing</span>) است و برای حملات <span dir="ltr">Amplification</span> (<span dir="ltr">DNS/NTP</span>) استفاده می‌شود. در <span dir="ltr">UDP</span> «اتصال» تعریف شفاف ندارد و تحلیل بر مبنای <span dir="ltr">Flow</span> است.

### ۷. لایه‌های 3، 4 و 7 OSI (ضریب ۳)
* **لایه ۳ (<span dir="ltr">Network</span>):** آدرس‌دهی و مسیریابی؛ واحد **<span dir="ltr">Packet</span>**، <span dir="ltr">IP</span> و <span dir="ltr">ICMP</span>.
* **لایه ۴ (<span dir="ltr">Transport</span>):** ارتباط انتها‌به‌انتها؛ **<span dir="ltr">Segment/Datagram</span>**، <span dir="ltr">TCP/UDP</span> و پورت‌ها.
* **لایه ۷ (<span dir="ltr">Application</span>):** پروتکل‌های برنامه؛ <span dir="ltr">HTTP</span>، <span dir="ltr">DNS</span>، <span dir="ltr">SMTP</span>، <span dir="ltr">FTP</span>، داده کاربر.

**SOC:** فایروال سنتی روی لایه ۳/۴ (<span dir="ltr">IP/Port</span>) تصمیم می‌گیرد؛ <span dir="ltr">WAF</span>، <span dir="ltr">Proxy</span> و <span dir="ltr">NGFW</span> روی لایه ۷ (<span dir="ltr">URL</span>، متد، محتوا). پس برای <span dir="ltr">SQL Injection</span> لاگ فایروال ساده کافی نیست و به لاگ لایه ۷ نیاز دارم.

### ۸. تأثیر NAT بر تحلیل لاگ (ضریب ۳)
**مسئله:** <span dir="ltr">NAT/PAT</span> چندین <span dir="ltr">IP</span> خصوصی را پشت یک <span dir="ltr">IP</span> عمومی (با پورت‌های متفاوت) پنهان می‌کند. لاگ فایروال بیرونی فقط <span dir="ltr">IP</span> عمومی را نشان می‌دهد و نمی‌دانم کدام دستگاه داخلی منبع بوده.  
**راه‌حل:** لاگ **<span dir="ltr">NAT Translation</span>** فایروال (<span dir="ltr">Pre-NAT</span> و <span dir="ltr">Post-NAT</span> با <span dir="ltr">Source Port</span>)، سپس با **زمان دقیق** و <span dir="ltr">DHCP/VPN/Proxy/EDR</span>، آن را به میزبان و کاربر نگاشت می‌کنم. همگام‌بودن زمان (<span dir="ltr">NTP</span>) حیاتی است. در جهت ورودی هم <span dir="ltr">IP</span> عمومی سرور به <span dir="ltr">IP</span> داخلی نگاشت می‌شود.  
**نتیجه:** بدون این نگاشت، «یک <span dir="ltr">IP</span> عمومی مشکوک» می‌تواند ده‌ها کاربر باشد و نتیجه‌گیری اشتباه می‌شود.

### ۹. Private IP (ضریب ۳)
**محدوده‌ها (<span dir="ltr">RFC 1918</span>):** `10.0.0.0/8`، `172.16.0.0/12` (تا `172.31.x.x`)، `192.168.0.0/16`. همچنین `127.0.0.0/8` (<span dir="ltr">Loopback</span>) و `169.254.0.0/16` (<span dir="ltr">APIPA</span>).  
**اهمیت در ترافیک خروجی:**
* <span dir="ltr">IP</span> خصوصی نباید در سمت اینترنت <span dir="ltr">Route</span> شود؛ دیدن **<span dir="ltr">Source</span> خصوصی** در سمت <span dir="ltr">WAN</span> یعنی <span dir="ltr">NAT</span> غلط، <span dir="ltr">Spoofing</span> یا نشت ترافیک.
* ترافیک از سرور <span dir="ltr">DMZ</span> یا اینترنتی به **<span dir="ltr">Destination</span> خصوصی** غیرمنتظره نشانه <span dir="ltr">Lateral Movement</span> یا <span dir="ltr">Pivoting</span> است.
* مسیریابی ترافیک خروجی به رنج داخلی از طریق <span dir="ltr">VPN/Tunnel</span> هم باید کنترل شود.

### ۱۰. Stateful و Stateless (ضریب ۳)
* **<span dir="ltr">Stateful</span>:** وضعیت اتصال را در **<span dir="ltr">Session Table</span>** نگه می‌دارد؛ پاسخ ترافیک مجاز خودکار مجاز می‌شود. نمونه: <span dir="ltr">Firewall</span> مدرن.
* **<span dir="ltr">Stateless</span>:** هر بسته را مستقل و فقط با <span dir="ltr">ACL</span> ارزیابی می‌کند (مثل <span dir="ltr">ACL</span> ساده روتر)؛ باید قوانین دو‌طرفه نوشته شوند.

**اطلاعات لاگ <span dir="ltr">Allow/Deny</span>:** <span dir="ltr">Source/Destination IP</span> و <span dir="ltr">Port</span>، <span dir="ltr">Protocol</span>، <span dir="ltr">Action</span>، نام <span dir="ltr">Rule</span>، <span dir="ltr">Bytes</span> و <span dir="ltr">Packets</span>، <span dir="ltr">Interface</span>، زمان و <span dir="ltr">Duration</span>.  
**تفسیر:** <span dir="ltr">Deny</span> یعنی فایروال جلو را گرفته و لزوماً حمله موفق نیست. اما **<span dir="ltr">Allow</span>** با حجم بایت خروجی بزرگ می‌تواند <span dir="ltr">Exfiltration</span> باشد. تعداد <span dir="ltr">Deny</span> زیاد و بعد یک <span dir="ltr">Allow</span> از همان منبع قابل‌توجه است.

### ۱۱. ARP و ARP Spoofing (ضریب ۳)
**<span dir="ltr">ARP</span>:** نگاشت <span dir="ltr">IP</span> به <span dir="ltr">MAC</span> در شبکه محلی (لایه ۲): «چه کسی <span dir="ltr">IP x</span> را دارد؟» و پاسخ با <span dir="ltr">MAC</span>.  
**<span dir="ltr">ARP Spoofing</span>:** مهاجم پاسخ‌های <span dir="ltr">ARP</span> جعلی (اغلب <span dir="ltr">Gratuitous</span>) می‌فرستد تا <span dir="ltr">IP</span> گیت‌وی را با <span dir="ltr">MAC</span> خودش به قربانی بشناساند. نتیجه: **<span dir="ltr">Man-in-the-Middle</span>**. ابزار: `arpspoof`، <span dir="ltr">Ettercap</span>، <span dir="ltr">Bettercap</span>.  
**تشخیص:** `arp -a` که یک <span dir="ltr">MAC</span> برای چند <span dir="ltr">IP</span> (مخصوصاً <span dir="ltr">Gateway</span>) نشان می‌دهد، تغییر ناگهانی <span dir="ltr">MAC</span> گیت‌وی، هشدار <span dir="ltr">Duplicate IP</span>، و فیلتر <span dir="ltr">Wireshark</span>: `arp.duplicate-address-detected` یا <span dir="ltr">ARP Reply</span> بدون <span dir="ltr">Request</span>.  
**پیشگیری:** <span dir="ltr">Dynamic ARP Inspection</span>، <span dir="ltr">Port Security</span>، <span dir="ltr">ARP</span> ایستا برای گیت‌وی.

### ۱۲. Subnet /24 (ضریب ۳)
`/24` یعنی ۲۴ بیت شبکه و ۸ بیت میزبان؛ <span dir="ltr">Mask</span> برابر `255.255.255.0`. کل آدرس‌ها $2^8 = 256$ است؛ یکی <span dir="ltr">Network Address</span> (`.0`) و یکی <span dir="ltr">Broadcast</span> (`.255`) است، پس **۲۵۴ <span dir="ltr">Host</span> قابل‌استفاده**.  
**<span dir="ltr">Subnet Mask</span>:** مشخص می‌کند کدام بخش <span dir="ltr">IP</span> شبکه و کدام میزبان است و بر اساس آن دستگاه می‌فهمد مقصد محلی است یا باید به <span dir="ltr">Gateway</span> برود. مثال: `192.168.1.0/24` ← از `.1` تا `.254`. `/23` ← ۵۱۰ میزبان.  
**SOC:** برای نوشتن <span dir="ltr">Rule</span> شبکه داخلی (<span dir="ltr">CIDR</span>) و تشخیص ترافیک بین <span dir="ltr">Subnet</span>ها ضروری است.

### ۱۳. فیلتر در Wireshark (ضریب ۳)
**<span dir="ltr">Display Filter</span> (بعد از <span dir="ltr">Capture</span>):**
```text
ip.addr == 10.0.0.5                      # هر جهت
ip.src == 10.0.0.5 && ip.dst == 8.8.8.8
tcp.port == 443        tcp.dstport == 445
ip.addr == 10.0.0.5 && tcp.port == 3389
dns        http.request.method == "POST"
tcp.flags.syn==1 && tcp.flags.ack==0
```
**<span dir="ltr">Capture Filter</span> (<span dir="ltr">BPF</span>، هنگام ضبط):** `host 10.0.0.5 and port 443`. نحو آن با <span dir="ltr">Display Filter</span> فرق دارد. برای تحلیل یک جریان: `Right-click ← Follow ← TCP Stream`. برای دید کلی: `Statistics ← Conversations/Endpoints`.

### ۱۴. DHCP و DORA (ضریب ۲)
**<span dir="ltr">DORA</span>:** <span dir="ltr">Discover</span> (کلاینت <span dir="ltr">broadcast</span>) ← <span dir="ltr">Offer</span> (سرور پیشنهاد) ← <span dir="ltr">Request</span> (انتخاب) ← <span dir="ltr">Acknowledge</span> (تأیید). پورت `UDP 67/68`.  
**اهمیت در <span dir="ltr">Incident</span>:** لاگ <span dir="ltr">DHCP</span> نگاشت **<span dir="ltr">IP ↔ MAC ↔ Hostname</span> ↔ زمان <span dir="ltr">Lease</span>** را می‌دهد؛ برای پاسخ به «در ساعت ۱۰:۰۵ چه کسی `IP 10.1.2.3` را داشت؟» لازم است، چون <span dir="ltr">IP</span>ها تغییر می‌کنند. حملات مرتبط: <span dir="ltr">Rogue DHCP</span> و <span dir="ltr">DHCP Starvation</span>.

### ۱۵. VLAN (ضریب ۲)
جداسازی منطقی لایه ۲ روی همان سخت‌افزار (استاندارد `802.1Q` با <span dir="ltr">Tag</span>). هر <span dir="ltr">VLAN</span> یک <span dir="ltr">Broadcast Domain</span> جداست؛ ترافیک بین <span dir="ltr">VLAN</span>ها فقط از <span dir="ltr">Router/Firewall</span> عبور می‌کند و همان‌جا قابل کنترل و لاگ است. کمک به **<span dir="ltr">Segmentation</span>**: جدا کردن کاربران، سرورها، مهمان‌ها و <span dir="ltr">IoT</span> و محدود کردن گسترش حمله. محدودیت: <span dir="ltr">VLAN Hopping</span> (<span dir="ltr">Double Tagging</span>). **SOC:** ترافیک غیرمنتظره بین <span dir="ltr">VLAN</span>ها نقض <span dir="ltr">Segmentation</span> است.

### ۱۶. VPN (ضریب ۲)
تونل رمزنگاری‌شده برای دسترسی امن (<span dir="ltr">IPsec</span>، <span dir="ltr">OpenVPN</span>، <span dir="ltr">WireGuard</span>، <span dir="ltr">SSL VPN</span>). در عمل **درگاه ورود به شبکه داخلی** است؛ اگر <span dir="ltr">Credential</span> دزدیده شود، مهاجم مثل کاربر داخلی عمل می‌کند.  
**بررسی <span dir="ltr">SOC</span>:** <span dir="ltr">Geo/ASN</span> غیرعادی، <span dir="ltr">Impossible Travel</span>، ساعت غیرکاری، چند <span dir="ltr">Failed</span> و سپس موفق، چند <span dir="ltr">Session</span> هم‌زمان، نبود <span dir="ltr">MFA</span>، دستگاه ناشناس، و رفتار بعد از اتصال (<span dir="ltr">Scan</span>، <span dir="ltr">RDP</span> به سرورها). همچنین آسیب‌پذیری خود <span dir="ltr">VPN Appliance</span> هدف مهاجمان است.

### ۱۷. ping، traceroute و nslookup (ضریب ۲)
* **`ping`:** <span dir="ltr">ICMP Echo</span> برای بررسی دسترس‌پذیری و تأخیر (نتیجه منفی لزوماً <span dir="ltr">Down</span> بودن نیست، <span dir="ltr">ICMP</span> ممکن است بسته باشد).
* **`traceroute / tracert`:** مسیر و تعداد <span dir="ltr">Hop</span>ها؛ پیدا کردن نقطه قطع یا تأخیر.
* **`nslookup / dig`:** بررسی <span dir="ltr">DNS</span>؛ `nslookup domain 8.8.8.8`، رکورد `MX`، <span dir="ltr">Reverse Lookup</span>.

**نکته <span dir="ltr">SOC</span>:** دامنه مشکوک را از ورکستیشن عادی <span dir="ltr">Resolve</span> نمی‌کنم؛ از <span dir="ltr">Sandbox</span> یا ابزار <span dir="ltr">Passive DNS/TI</span> استفاده می‌کنم.

### ۱۸. Proxy و Reverse Proxy (ضریب ۲)
* **<span dir="ltr">Forward Proxy</span>:** بین **کلاینت‌های داخلی و اینترنت**؛ هویت کلاینت را پنهان می‌کند، <span dir="ltr">URL</span> را فیلتر و ثبت می‌کند. لاگ آن منبع عالی برای شکار <span dir="ltr">C2</span> و دانلود بدافزار است.
* **<span dir="ltr">Reverse Proxy</span>:** جلوی **سرورها**؛ سرور اصلی را پنهان می‌کند، <span dir="ltr">Load Balancing</span>، <span dir="ltr">TLS Termination</span> و <span dir="ltr">WAF</span> (مثل <span dir="ltr">Nginx</span>، <span dir="ltr">HAProxy</span>).

**نکته <span dir="ltr">SOC</span>:** پشت <span dir="ltr">Reverse Proxy</span>، <span dir="ltr">IP</span> کلاینت در لاگ سرور همان <span dir="ltr">IP</span> پراکسی است؛ باید هدر `X-Forwarded-For` را بخوانم.

---

# بخش ۴: CEH & PWK (۱۶ سؤال)

### ۱. MITRE ATT&CK و Cyber Kill Chain (ضریب ۵)
**<span dir="ltr">Kill Chain</span> (<span dir="ltr">Lockheed Martin</span>، ۷ مرحله، خطی):** <span dir="ltr">Reconnaissance</span> ← <span dir="ltr">Weaponization</span> ← <span dir="ltr">Delivery</span> ← <span dir="ltr">Exploitation</span> ← <span dir="ltr">Installation</span> ← <span dir="ltr">Command & Control</span> ← <span dir="ltr">Actions on Objectives</span>.  
**<span dir="ltr">MITRE ATT&CK</span>:** پایگاه دانش از **<span dir="ltr">Tactic</span>** (هدف، مثل <span dir="ltr">Initial Access</span>) و **<span dir="ltr">Technique</span>** (روش، با شناسه مثل `T1110` <span dir="ltr">Brute Force</span>) که از مشاهده حملات واقعی ساخته شده. غیرخطی و بسیار جزئی‌تر است.

**کاربرد برای <span dir="ltr">SOC</span>:**
1. **زبان مشترک** در <span dir="ltr">Ticket</span> و گزارش (مثلاً `T1059.001` <span dir="ltr">PowerShell</span>، `T1070.001` پاک کردن لاگ، `T1078` <span dir="ltr">Valid Accounts</span>).
2. نگاشت <span dir="ltr">Rule</span>ها و **شناسایی شکاف‌های پوشش** <span dir="ltr">Detection</span>.
3. تعیین مرحله حمله و **پیش‌بینی قدم بعدی** (بعد از <span dir="ltr">Credential Access</span>، انتظار <span dir="ltr">Lateral Movement</span>).
4. هدایت <span dir="ltr">Threat Hunting</span>.

**پاسخ مصاحبه:** «<span dir="ltr">Kill Chain</span> نگاه کلان به مراحل حمله می‌دهد و <span dir="ltr">ATT&CK</span> جزئیات رفتار مهاجم را؛ من هر <span dir="ltr">Alert</span> را به <span dir="ltr">Technique</span> نگاشت می‌کنم تا بفهمم حمله در چه مرحله‌ای است و چه چیزی را باید جستجو کنم.»

### ۲. رمزنگاری Symmetric و Asymmetric (ضریب ۲)
* **<span dir="ltr">Symmetric</span>:** یک کلید مشترک برای رمز و رمزگشایی؛ سریع؛ مناسب داده‌های حجیم (<span dir="ltr">AES</span>). مشکل: توزیع امن کلید.
* **<span dir="ltr">Asymmetric</span>:** جفت‌کلید عمومی/خصوصی (<span dir="ltr">RSA</span>، <span dir="ltr">ECC</span>)؛ کندتر؛ مناسب تبادل کلید و **امضای دیجیتال**.

در عمل ترکیبی هستند: <span dir="ltr">TLS</span> از <span dir="ltr">Asymmetric</span> برای تبادل کلید و از <span dir="ltr">Symmetric</span> برای انتقال داده استفاده می‌کند. **ارتباط با <span dir="ltr">SOC</span>:** <span dir="ltr">Ransomware</span> کلید <span dir="ltr">AES</span> فایل‌ها را با کلید عمومی <span dir="ltr">RSA</span> مهاجم قفل می‌کند، پس بدون کلید خصوصی بازیابی ممکن نیست.

### ۳. Privilege Escalation (ضریب ۴)
**مفهوم:** گرفتن سطح دسترسی بالاتر از آنچه حساب اولیه دارد. **عمودی** (کاربر عادی ← <span dir="ltr">Admin/root</span>) و **افقی** (دسترسی به حساب هم‌سطح دیگر).

**<span dir="ltr">Windows</span>:** <span dir="ltr">Unquoted Service Path</span>، دسترسی ضعیف روی سرویس یا باینری، <span dir="ltr">Token Impersonation</span> (`SeImpersonatePrivilege` و <span dir="ltr">Potato</span>)، `AlwaysInstallElevated`، <span dir="ltr">UAC Bypass</span>، آسیب‌پذیری وصله‌نشده.  
**<span dir="ltr">Linux</span>:** باینری <span dir="ltr">SUID</span>، پیکربندی غلط `sudo` (`sudo -l` با `NOPASSWD`)، <span dir="ltr">Cron Job</span> قابل‌نوشتن، <span dir="ltr">Kernel Exploit</span> (مثل <span dir="ltr">Dirty Pipe</span>).

**ردپا در لاگ:** `4672` (<span dir="ltr">Special Privileges</span>)، `4728`/`4732` (افزودن به گروه <span dir="ltr">Privileged</span>)، `4688` با `whoami /priv`، پروسس کاربر عادی که <span dir="ltr">Child</span> سطح `SYSTEM` می‌سازد. در لینوکس: خط‌های `sudo`/`su` در `auth.log` و تغییر `chmod u+s`.  
**شک یا اثبات:** اجرای `whoami /priv` تنها یک <span dir="ltr">Recon</span> است؛ اثبات زمانی است که پروسس واقعاً با <span dir="ltr">Privilege</span> بالاتر اجرا شود.

### ۴. Lateral Movement (ضریب ۴)
**مفهوم:** حرکت مهاجم از سیستم اولیه به سیستم‌های دیگر شبکه برای رسیدن به هدف (`T1021`).  
**روش‌ها:** <span dir="ltr">RDP</span>، <span dir="ltr">SMB/PsExec</span>، <span dir="ltr">WMI</span>، <span dir="ltr">WinRM/PowerShell Remoting</span>، <span dir="ltr">SSH</span>، <span dir="ltr">Pass-the-Hash</span>، <span dir="ltr">Pass-the-Ticket</span>.

**نشانه‌های لاگ:**
* `4624` با <span dir="ltr">Type 3</span> یا `10` از یک ورکستیشن به **چندین هاست در زمان کوتاه** با یک حساب
* `4648` (استفاده از <span dir="ltr">Credential</span> صریح)، `4672`
* `7045` نصب سرویس (`PSEXESVC`)، `5140`/`5145` دسترسی به `ADMIN$` و `C$`
* <span dir="ltr">Sysmon 1</span> با <span dir="ltr">Parent</span> برابر `wmiprvse.exe` یا `services.exe`
* ترافیک <span dir="ltr">East-West</span> روی `445`/`3389`/`5985` از <span dir="ltr">Workstation</span> به <span dir="ltr">Workstation</span>

**دید <span dir="ltr">SOC</span>:** یک `4624` <span dir="ltr">Type 3</span> عادی است؛ **الگو** (یک حساب، چند هاست، ساعت غیرعادی) نشانه‌ی قوی است.

### ۵. تشخیص ایمیل Phishing (ضریب ۴)
**<span dir="ltr">Header</span>:**
* اختلاف `From` با `Reply-To` / `Return-Path`
* نتیجه <span dir="ltr">SPF/DKIM/DMARC</span> در `Authentication-Results` (<span dir="ltr">Fail</span> یا <span dir="ltr">Softfail</span>)
* مسیر `Received` که با فرستنده ادعایی نمی‌خواند
* دامنه شبیه‌سازی‌شده (`rnicrosoft.com`، `paypa1.com`) یا <span dir="ltr">Display Name</span> جعلی

**لینک:** نمایش متن با مقصد واقعی (<span dir="ltr">Hover</span>) فرق دارد، <span dir="ltr">URL Shortener</span>، <span dir="ltr">IP</span> به‌جای دامنه، دامنه تازه‌ثبت.  
**پیوست:** `.docm`، `.xlsm`، `.iso`، `.html`، `.one`، پسوند دوگانه (`invoice.pdf.exe`)، <span dir="ltr">ZIP</span> با پسورد.  
**محتوا:** فوریت، تهدید، درخواست پسورد یا پرداخت.

**اقدام <span dir="ltr">SOC</span>:** روی لینک کلیک نمی‌کنم؛ در <span dir="ltr">Sandbox/URLScan/VirusTotal</span> بررسی می‌کنم. با لاگ <span dir="ltr">Proxy</span> و <span dir="ltr">Mail Gateway</span> می‌فهمم چه کسانی ایمیل گرفتند و **چه کسانی کلیک کردند**. ایمیل را از <span dir="ltr">Mailbox</span>ها پاک، فرستنده و دامنه را مسدود و اگر کسی <span dir="ltr">Credential</span> وارد کرده، پسورد را ریست و <span dir="ltr">Session</span> را باطل می‌کنم.

### ۶. CIA Triad (ضریب ۲)
* **<span dir="ltr">Confidentiality</span> (محرمانگی):** فقط افراد مجاز دسترسی دارند؛ رمزنگاری، کنترل دسترسی، <span dir="ltr">MFA</span>. نقض: نشت دیتابیس.
* **<span dir="ltr">Integrity</span> (یکپارچگی):** داده بدون تغییر غیرمجاز می‌ماند؛ <span dir="ltr">Hash</span>، امضا، <span dir="ltr">FIM</span>. نقض: دستکاری فایل یا لاگ.
* **<span dir="ltr">Availability</span> (دسترس‌پذیری):** سیستم در زمان لازم در دسترس است؛ <span dir="ltr">Redundancy</span>، <span dir="ltr">Backup</span>. نقض: <span dir="ltr">DDoS</span>، <span dir="ltr">Ransomware</span>.

هر <span dir="ltr">Incident</span> را می‌توان بر اساس اینکه کدام ضلع را نقض کرده دسته‌بندی کرد (برای تعیین <span dir="ltr">Severity</span>).

### ۷. مراحل تست نفوذ (ضریب ۳)
۱) <span dir="ltr">Reconnaissance (Passive/Active)</span> ← ۲) <span dir="ltr">Scanning</span> و <span dir="ltr">Enumeration</span> ← ۳) <span dir="ltr">Gaining Access (Exploitation)</span> ← ۴) <span dir="ltr">Privilege Escalation</span> ← ۵) <span dir="ltr">Maintaining Access / Post-Exploitation</span> (<span dir="ltr">Persistence</span>، <span dir="ltr">Lateral Movement</span>) ← ۶) <span dir="ltr">Covering Tracks</span> ← ۷) **<span dir="ltr">Reporting</span>** (یافته‌ها، شدت، راه‌حل).  
**دید <span dir="ltr">SOC</span>:** تحلیلگر هر مرحله را در لاگ دنبال می‌کند: <span dir="ltr">Scan</span> در <span dir="ltr">Firewall</span>، <span dir="ltr">Exploit</span> در <span dir="ltr">IDS/Web</span>، <span dir="ltr">Persistence</span> در <span dir="ltr">Windows/Linux</span>.

### ۸. Vulnerability Scanning و Penetration Testing (ضریب ۳)
| معیار | Vulnerability Scan | Pentest |
| :--- | :--- | :--- |
| روش | خودکار و گسترده | دستی/نیمه‌خودکار و هدفمند |
| هدف | شناسایی آسیب‌پذیری | اثبات **قابلیت سوءاستفاده** و زنجیره حمله |
| <span dir="ltr">Exploit</span> | معمولاً خیر | بله (در محدوده مجاز) |
| ابزار | <span dir="ltr">Nessus</span>، <span dir="ltr">OpenVAS</span>، <span dir="ltr">Qualys</span> | <span dir="ltr">Metasploit</span>، <span dir="ltr">Burp</span>، دستی |
| خروجی | لیست و <span dir="ltr">CVSS</span> (<span dir="ltr">False Positive</span> زیاد) | گزارش سناریوی نفوذ |

**SOC:** <span dir="ltr">IP</span> اسکنرهای مجاز باید در <span dir="ltr">Whitelist</span> یا برچسب شوند تا <span dir="ltr">Alert</span> اشتباه ندهند؛ ولی اسکن ناشناس از همین الگوها استفاده می‌کند.

### ۹. Nmap (ضریب ۳)
ابزار کشف <span dir="ltr">Host</span>، اسکن پورت و تشخیص سرویس.
* **`-sS` (<span dir="ltr">SYN/Half-open/Stealth</span>):** فقط `SYN` می‌فرستد؛ اگر `SYN-ACK` آمد پورت باز است و به‌جای `ACK`، `RST` می‌فرستد (<span dir="ltr">Handshake</span> کامل نمی‌شود). نیاز به `Root`.
* **`-sV`:** با <span dir="ltr">Probe</span> و <span dir="ltr">Banner Grabbing</span> **نام و نسخه سرویس** را تشخیص می‌دهد.

سایر: `-p-`، `-O`، `-A`، `-sU`، `-Pn`، `--script`.  
**ردپا:** تعداد زیاد `SYN` به پورت‌های متفاوت بدون تکمیل اتصال؛ در `-sV` درخواست‌های غیرعادی و <span dir="ltr">User-Agent</span> شامل `Nmap Scripting Engine` در لاگ وب.

### ۱۰. انواع Malware (ضریب ۳)
* **<span dir="ltr">Trojan</span>:** برنامه ظاهراً سالم که کار مخرب می‌کند؛ **خودتکثیر ندارد** و به فریب کاربر متکی است.
* **<span dir="ltr">Worm</span>:** خودش از طریق شبکه **بدون دخالت کاربر** پخش می‌شود (<span dir="ltr">WannaCry/EternalBlue</span>).
* **<span dir="ltr">Virus</span>:** به فایل میزبان می‌چسبد و با اجرای آن فعال می‌شود.
* **<span dir="ltr">Ransomware</span>:** فایل‌ها را رمز و باج طلب می‌کند. نشانه‌ها: تغییر نام دسته‌جمعی فایل‌ها، `vssadmin delete shadows`، فایل یادداشت باج.
* دیگر: <span dir="ltr">RAT</span>، <span dir="ltr">Backdoor</span>، <span dir="ltr">Rootkit</span>، <span dir="ltr">Spyware</span>، <span dir="ltr">Dropper</span>، <span dir="ltr">Fileless</span>.

**اثر بر پاسخ:** <span dir="ltr">Worm</span> و <span dir="ltr">Ransomware</span> یعنی **<span dir="ltr">Isolation</span> سریع**؛ <span dir="ltr">Trojan/RAT</span> یعنی بررسی <span dir="ltr">C2</span> و <span dir="ltr">Persistence</span>.

### ۱۱. IDS و IPS (ضریب ۳)
* **<span dir="ltr">IDS</span>:** **تشخیص و هشدار**؛ معمولاً <span dir="ltr">Out-of-band</span> (روی <span dir="ltr">SPAN/TAP</span>)، ترافیک را کپی می‌بیند، چیزی را مسدود نمی‌کند.
* **<span dir="ltr">IPS</span>:** **تشخیص و جلوگیری**؛ **<span dir="ltr">Inline</span>** است و بسته‌ها را <span dir="ltr">Drop</span> می‌کند. خطا (<span dir="ltr">False Positive</span>) می‌تواند ترافیک سالم را قطع کند.

**جایگاه:** <span dir="ltr">NIDS/NIPS</span> در <span dir="ltr">Perimeter</span>، <span dir="ltr">DMZ</span> و بخش‌های داخلی؛ <span dir="ltr">HIDS</span> روی میزبان (<span dir="ltr">Wazuh</span>، <span dir="ltr">OSSEC</span>). نمونه ابزار: <span dir="ltr">Snort</span>، <span dir="ltr">Suricata</span>، <span dir="ltr">Zeek</span>.  
**SOC:** هشدار <span dir="ltr">IDS</span> یک **نشانه** است؛ باید <span dir="ltr">Payload</span>، <span dir="ltr">Response</span> سرور و ترافیک بعدی را بررسی کنم تا موفقیت حمله مشخص شود.

### ۱۲. CVE و CVSS (ضریب ۳)
**<span dir="ltr">CVE</span>:** شناسه یکتا برای آسیب‌پذیری عمومی (مثال: `CVE-2021-44228` مربوط به <span dir="ltr">Log4Shell</span>).  
**<span dir="ltr">CVSS</span>:** امتیاز شدت ۰ تا ۱۰: <span dir="ltr">Low</span> (`0.1–3.9`)، <span dir="ltr">Medium</span> (`4.0–6.9`)، <span dir="ltr">High</span> (`7.0–8.9`)، <span dir="ltr">Critical</span> (`9.0–10`). بر اساس <span dir="ltr">Attack Vector</span>، <span dir="ltr">Complexity</span>، <span dir="ltr">Privileges</span>، <span dir="ltr">User Interaction</span> و اثر روی <span dir="ltr">CIA</span>.  
**اولویت‌بندی واقعی:** فقط <span dir="ltr">CVSS</span> کافی نیست. عوامل: آیا **در اینترنت در معرض** است؟ اهمیت دارایی؟ **<span dir="ltr">Exploit</span> در طبیعت** (<span dir="ltr">CISA KEV</span>، <span dir="ltr">EPSS</span>)؟ <span dir="ltr">Exploit</span> عمومی دارد؟ کنترل جایگزین وجود دارد؟ مثلاً <span dir="ltr">CVSS 7</span> روی سرور اینترنتی با <span dir="ltr">Exploit</span> فعال مهم‌تر از <span dir="ltr">CVSS 9</span> روی سیستم ایزوله است.

### ۱۳. Hash و VirusTotal (ضریب ۳)
**<span dir="ltr">Hash</span>:** اثرانگشت یک‌طرفه با طول ثابت از محتوای فایل. <span dir="ltr">SHA-256</span> امن است؛ <span dir="ltr">MD5</span> و <span dir="ltr">SHA-1</span> در برابر <span dir="ltr">Collision</span> ضعیف‌اند ولی هنوز در <span dir="ltr">IOC</span> دیده می‌شوند.  
**روش کار:**
```powershell
Get-FileHash file.exe -Algorithm SHA256       # ویندوز
sha256sum file                                  # لینوکس
```
(یا از <span dir="ltr">Sysmon 1 / EDR</span>). سپس **فقط هش را** در <span dir="ltr">VirusTotal</span> جستجو می‌کنم (نه آپلود فایل حساس): تعداد <span dir="ltr">Detection</span>، <span dir="ltr">First Seen</span>، نام خانواده، <span dir="ltr">Behavior</span> و ارتباط با دامنه/<span dir="ltr">IP</span>. هش را در <span dir="ltr">EDR/SIEM</span> روی کل سازمان جستجو می‌کنم (<span dir="ltr">IOC Sweep</span>).  
**محدودیت:** تغییر یک بایت، هش را عوض می‌کند. هش «تمیز» یا ناشناخته به معنی بی‌خطر نیست (بدافزار هدفمند)؛ علاوه بر آن به رفتار و روش‌هایی مثل <span dir="ltr">Fuzzy Hash</span> نیاز است.

### ۱۴. Metasploit و Meterpreter (ضریب ۲)
**<span dir="ltr">Metasploit</span>:** فریم‌ورک <span dir="ltr">Exploit</span> و <span dir="ltr">Payload</span>. **<span dir="ltr">Meterpreter</span>:** <span dir="ltr">Payload</span> پیشرفته و عمدتاً **<span dir="ltr">In-Memory</span>** با قابلیت‌هایی مثل `shell`، `hashdump`، `migrate`، `keylogger` و <span dir="ltr">Port Forwarding</span>.  
**ردپا:** اتصال <span dir="ltr">Reverse TCP</span> (پورت پیش‌فرض `4444` هرچند قابل‌تغییر)، <span dir="ltr">Signature Exploit</span> در <span dir="ltr">IDS</span> (مثل `MS17-010`)، <span dir="ltr">PowerShell Encoded</span>، <span dir="ltr">Injection</span> (<span dir="ltr">Sysmon 8/10</span>)، دسترسی به <span dir="ltr">LSASS</span>، پروسس عادی با اتصال شبکه‌ای غیرعادی. چون پورت و <span dir="ltr">Signature</span> قابل‌تغییر است، تحلیل **رفتاری** مهم‌تر است.

### ۱۵. Social Engineering (ضریب ۲)
دستکاری روانی انسان برای افشای اطلاعات یا انجام عمل. **مثال‌ها:**
۱) **<span dir="ltr">Phishing/Spear Phishing</span>:** ایمیل جعلی هدفمند.  
۲) **<span dir="ltr">Vishing</span>:** تماس تلفنی به‌عنوان پشتیبانی <span dir="ltr">IT</span> برای گرفتن پسورد یا کد <span dir="ltr">MFA</span>.

همچنین: <span dir="ltr">Pretexting</span>، <span dir="ltr">Baiting</span> (<span dir="ltr">USB</span> آلوده)، <span dir="ltr">Tailgating</span>، <span dir="ltr">MFA Fatigue</span>. دفاع: آموزش، <span dir="ltr">MFA</span> مقاوم، فرآیند گزارش. در <span dir="ltr">SOC</span> تحلیل ایمیل‌های گزارش‌شده کاربران جزو کارهای روزمره است.

### ۱۶. Active و Passive Recon (ضریب ۲)
* **<span dir="ltr">Passive</span>:** بدون تماس مستقیم با هدف؛ <span dir="ltr">WHOIS</span>، <span dir="ltr">DNS</span> عمومی، <span dir="ltr">Shodan</span>، <span dir="ltr">Google Dorks</span>، <span dir="ltr">Certificate Transparency</span> (`crt.sh`)، <span dir="ltr">LinkedIn</span>. **در لاگ هدف دیده نمی‌شود.**
* **<span dir="ltr">Active</span>:** تعامل مستقیم؛ <span dir="ltr">Nmap</span>، <span dir="ltr">Ping Sweep</span>، <span dir="ltr">Banner Grabbing</span>، <span dir="ltr">Directory Brute Force</span>. **در لاگ دیده می‌شود** و <span dir="ltr">SOC</span> فقط همین را می‌بیند.

---

# بخش ۵: Web (۱۶ سؤال)

### ۱. SQL Injection در لاگ وب‌سرور (ضریب ۵)
**مفهوم:** ورودی کاربر داخل <span dir="ltr">Query</span> دیتابیس قرار می‌گیرد و ساختار آن را تغییر می‌دهد.  
**نشانه‌ها در <span dir="ltr">Query String</span> (<span dir="ltr">URL-encoded</span> هم دیده می‌شود):**
* `' OR 1=1--`، `' OR '1'='1`، `%27`
* `UNION SELECT`، `ORDER BY 5`
* `information_schema`، `@@version`، `sleep(5)`، `benchmark(`، `xp_cmdshell`
* <span dir="ltr">User-Agent</span> برابر `sqlmap`

نمونه لاگ:
```text
203.0.113.9 - - [10/Dec/2026:21:14:03] "GET /item.php?id=1%27%20UNION%20SELECT%20null,version()-- HTTP/1.1" 200 5321
```
**ارزیابی موفقیت:** وجود <span dir="ltr">Payload</span> به‌تنهایی «تلاش» است. موفقیت را با این موارد می‌سنجم: <span dir="ltr">Status 200</span> با **اندازه پاسخ متفاوت**، خطای `500` (<span dir="ltr">Error-based</span>)، زمان پاسخ بالا (<span dir="ltr">Time-based Blind</span>)، ادامه درخواست‌ها برای استخراج جدول‌ها، و لاگ دیتابیس. توجه: <span dir="ltr">Body</span> درخواست <span dir="ltr">POST</span> در <span dir="ltr">Access Log</span> پیش‌فرض نیست؛ به <span dir="ltr">WAF</span> یا لاگ اپلیکیشن نیاز دارم.  
**پاسخ مصاحبه:** «<span dir="ltr">Payload</span> در <span dir="ltr">URL</span> نشان‌دهنده تلاش است. با <span dir="ltr">Status</span>، <span dir="ltr">Size</span> و ادامه رفتار تعیین می‌کنم موفق بوده یا خیر.»

### ۲. XSS (ضریب ۴)
**مفهوم:** تزریق <span dir="ltr">JavaScript</span> به صفحه‌ای که در مرورگر قربانی اجرا می‌شود. **انواع:** <span dir="ltr">Reflected</span>، <span dir="ltr">Stored</span>، <span dir="ltr">DOM-based</span>. هدف: سرقت <span dir="ltr">Cookie/Session</span>، <span dir="ltr">Keylogging</span>، <span dir="ltr">Redirect</span>.  
**<span dir="ltr">Payload</span> رایج:**
```html
<script>alert(1)</script>
<img src=x onerror=alert(1)>
<svg onload=alert(1)>
javascript:alert(1)
%3Cscript%3Edocument.cookie... (حالت Encode‌شده)
```
**در لاگ:** `<script`، `onerror=`، `onload=`، `document.cookie`، `%3C`/`%3E` در پارامترها. <span dir="ltr">Stored XSS</span> معمولاً در <span dir="ltr">POST</span> است و در <span dir="ltr">Access Log</span> کامل دیده نمی‌شود.  
**دید <span dir="ltr">SOC</span>:** لاگ فقط تلاش را نشان می‌دهد؛ اجرای موفق در مرورگر اتفاق می‌افتد. پیشگیری: <span dir="ltr">Output Encoding</span>، <span dir="ltr">CSP</span>، `HttpOnly`.

### ۳. کدهای وضعیت HTTP (ضریب ۴)
| کد | معنا | کاربرد در تحلیل |
| :--- | :--- | :--- |
| `200` | موفق | پاسخ موفق؛ با <span dir="ltr">Payload</span> یعنی ممکن است حمله مؤثر بوده |
| `301/302` | <span dir="ltr">Redirect</span> | بعد از <span dir="ltr">Login</span> موفق معمولاً `302` |
| `401` | نیاز به احراز هویت | <span dir="ltr">Brute Force</span>: `401` زیاد |
| `403` | ممنوع | دسترسی به مسیر حساس (<span dir="ltr">Admin</span>) را نشان می‌دهد |
| `404` | یافت نشد | `404` زیاد از یک <span dir="ltr">IP</span> = <span dir="ltr">Directory Brute Force/Scan</span> |
| `500` | خطای سرور | بعد از <span dir="ltr">Payload</span>: <span dir="ltr">Injection</span> احتمالی، <span dir="ltr">Error-based</span> |

**الگوها:** `401` متعدد بعد از آن `200`/`302` = احتمال موفقیت <span dir="ltr">Brute Force</span>؛ `200` روی مسیر عجیب مثل `/uploads/shell.php` = <span dir="ltr">Webshell</span>؛ افزایش ناگهانی `500` = تلاش <span dir="ltr">Exploit</span> یا خرابی.

### ۴. RESTful API (ضریب ۲)
معماری طراحی <span dir="ltr">API</span> روی <span dir="ltr">HTTP</span> با **منابع** (<span dir="ltr">URL</span>) و متدهای `GET/POST/PUT/PATCH/DELETE`، معمولاً **<span dir="ltr">Stateless</span>** و با فرمت <span dir="ltr">JSON</span>، احراز هویت با <span dir="ltr">Token/API Key/JWT</span>. مثال: `GET /api/users/15`. ریسک‌های رایج: <span dir="ltr">BOLA/IDOR</span> (عوض کردن `id` برای دسترسی به داده دیگران)، <span dir="ltr">Rate Limit</span> ضعیف، <span dir="ltr">Token</span> لو‌رفته. در لاگ: شمارش پشت‌سرهم `/api/users/1..N` از یک <span dir="ltr">IP</span> نشانه <span dir="ltr">Enumeration</span> است.

### ۵. Directory Traversal (ضریب ۳)
**مفهوم:** خارج‌شدن از پوشه مجاز با `../` برای خواندن فایل‌های سیستم.  
**الگوها:**
```text
GET /download?file=../../../../etc/passwd
..%2f..%2f   %2e%2e%2f   ..%252f (Double Encoding)   ..\..\windows\win.ini
```
**دید <span dir="ltr">SOC</span>:** هدف‌های معمول `/etc/passwd`، `win.ini`، `.env`. پاسخ **`200` با اندازه معنادار** احتمال موفقیت می‌دهد؛ `400`/`403`/`404` معمولاً ناموفق است. ارتباط نزدیک با <span dir="ltr">LFI</span>.

### ۶. CSRF و تفاوت با XSS (ضریب ۳)
**<span dir="ltr">CSRF</span>:** مهاجم کاربر لاگین‌شده را فریب می‌دهد تا مرورگرش درخواست ناخواسته به سایت هدف بفرستد (<span dir="ltr">Cookie</span> خودکار ضمیمه می‌شود). مهاجم **نمی‌تواند پاسخ را بخواند**، فقط اقدام انجام می‌دهد (تغییر ایمیل، انتقال پول).  
**تفاوت با <span dir="ltr">XSS</span>:** در <span dir="ltr">XSS</span> کد مهاجم **داخل سایت هدف** اجرا می‌شود و می‌تواند داده بخواند و حتی توکن <span dir="ltr">CSRF</span> را بدزدد. <span dir="ltr">CSRF</span> به اعتماد سایت به مرورگر، <span dir="ltr">XSS</span> به اعتماد مرورگر به سایت تکیه دارد.  
**دفاع:** <span dir="ltr">CSRF Token</span>، `SameSite` <span dir="ltr">Cookie</span>، بررسی <span dir="ltr">Origin/Referer</span>. در لاگ: درخواست تغییر وضعیت با `Referer` از دامنه خارجی.

### ۷. Session Hijacking (ضریب ۳)
**مفهوم:** دزدیدن یا حدس زدن <span dir="ltr">Session ID</span> برای جعل هویت کاربر. **<span dir="ltr">Cookie</span>** معمولاً <span dir="ltr">Session ID</span> را نگه می‌دارد.  
**راه‌ها:** <span dir="ltr">XSS</span>، شنود روی <span dir="ltr">HTTP</span>، <span dir="ltr">Session Fixation</span>، بدافزار <span dir="ltr">Infostealer</span>.  
**تشخیص:** یک <span dir="ltr">Session ID</span> با دو <span dir="ltr">IP/User-Agent</span>/موقعیت جغرافیایی متفاوت، تغییر ناگهانی رفتار. **دفاع:** `HttpOnly`، `Secure`، `SameSite`، تعویض <span dir="ltr">Session</span> بعد از <span dir="ltr">Login</span>، انقضای کوتاه، <span dir="ltr">MFA</span>.

### ۸. تشخیص ابزارهای اسکن از User-Agent (ضریب ۳)
نمونه‌ها: `sqlmap/1.x`، `Nikto/2.x`، `Nmap Scripting Engine`، `Acunetix`، `gobuster`، `dirbuster`، `wfuzz`، `python-requests`، `curl`.  
**محدودیت:** <span dir="ltr">User-Agent</span> را به‌راحتی می‌توان جعل کرد؛ پس **رفتار** را هم می‌سنجم: نرخ بالای درخواست، `404` زیاد، مسیرهای شناخته‌شده (`/phpmyadmin`، `/.env`، `/wp-login.php`، `/cgi-bin`)، و <span dir="ltr">Payload</span>های تکراری.
```text
user_agent.original : *sqlmap* or user_agent.original : *nikto*
```

### ۹. WAF (ضریب ۳)
فایروال **لایه ۷** جلوی اپلیکیشن که درخواست‌های <span dir="ltr">HTTP</span> را با <span dir="ltr">Rule</span> (مثل <span dir="ltr">OWASP CRS</span>) بررسی می‌کند. متوقف می‌کند: <span dir="ltr">SQLi</span>، <span dir="ltr">XSS</span>، <span dir="ltr">Traversal</span>، <span dir="ltr">Command Injection</span>، <span dir="ltr">Bot</span> و <span dir="ltr">Rate Limit</span>. دو حالت: <span dir="ltr">Detection</span> (فقط لاگ) و <span dir="ltr">Blocking</span>. **محدودیت:** دور زدن با <span dir="ltr">Encoding</span>، ناتوانی در خطاهای منطق کسب‌وکار، و جایگزین کدنویسی امن نیست.  
**SOC:** «<span dir="ltr">Blocked</span>» در <span dir="ltr">WAF</span> یعنی حمله متوقف شده، اما باید بررسی کنم همان <span dir="ltr">Payload</span> (یا نوع دیگری) **<span dir="ltr">Allowed</span>** شده یا نه. فیلدهای لاگ: <span dir="ltr">Rule ID</span>، <span dir="ltr">Action</span>، <span dir="ltr">URI</span>.

### ۱۰. File Upload (ضریب ۳)
**آسیب‌پذیری:** اپلیکیشن آپلود فایل را بدون اعتبارسنجی می‌پذیرد، مهاجم **<span dir="ltr">Webshell</span>** (`.php`, `.jsp`, `.aspx`) آپلود و اجرا می‌کند (<span dir="ltr">RCE</span>).  
**پیشگیری:** <span dir="ltr">Allowlist</span> پسوند، بررسی **محتوا/<span dir="ltr">Magic Bytes</span>** (نه فقط <span dir="ltr">Content-Type</span>)، تغییر نام فایل، ذخیره **خارج از <span dir="ltr">Web Root</span>** یا بدون اجرا، محدودیت اندازه، اسکن آنتی‌ویروس، غیرفعال‌کردن اجرا در پوشه آپلود.  
**تشخیص:** `POST /upload` سپس `GET /uploads/x.php`، پسوند دوگانه، فایل جدید در <span dir="ltr">Web Root</span> (<span dir="ltr">FIM</span>)، و **پروسس وب‌سرور که <span dir="ltr">Shell</span> می‌سازد** (`w3wp.exe` ← `cmd.exe` یا `apache2` ← `sh`) که شاخص قوی <span dir="ltr">RCE</span> است.

### ۱۱. Command Injection و تفاوت با SQLi (ضریب ۳)
**مفهوم:** ورودی کاربر به **دستور سیستم‌عامل** تزریق می‌شود (از متدهای `system`/`exec`) با جداکننده‌هایی مثل `;`، `|`، `&&`، `` ` ``، `$()`.  
**نمونه لاگ:** `?host=127.0.0.1;cat+/etc/passwd`، `|whoami`، `%3Bid`.  
**تفاوت:** <span dir="ltr">SQLi</span> ساختار **<span dir="ltr">Query</span> دیتابیس** را دستکاری می‌کند و در محدوده <span dir="ltr">DB</span> می‌ماند؛ <span dir="ltr">Command Injection</span> **کد روی <span dir="ltr">OS</span>** با دسترسی کاربر وب‌سرور اجرا می‌کند (<span dir="ltr">RCE</span>) و معمولاً شدیدتر است. **ردپا:** پروسس <span dir="ltr">Shell</span> از وب‌سرور، اتصال خروجی. پیشگیری: عدم فراخوانی <span dir="ltr">Shell</span>، <span dir="ltr">API</span> امن، <span dir="ltr">Validation</span>.

### ۱۲. Brute Force روی Login در Access Log (ضریب ۳)
**الگو:** تعداد زیاد `POST /login` (یا `/wp-login.php`، `/xmlrpc.php`) از یک <span dir="ltr">IP</span> در زمان کوتاه، با پاسخ‌های مشابه (اندازه ثابت، `200` یا `401`).  
**تشخیص موفقیت:** یک درخواست با **اندازه/<span dir="ltr">Status</span> متفاوت** (مثلاً `302 Redirect`) بین شکست‌ها، یا درخواست به صفحه <span dir="ltr">Dashboard</span> بعد از آن.  
**تنوع:** حمله توزیع‌شده از <span dir="ltr">IP</span>های متعدد (<span dir="ltr">Credential Stuffing</span>)، <span dir="ltr">Low-and-Slow</span> و <span dir="ltr">Spray</span> با نام کاربری‌های متعدد.
```text
stats count by source.ip, url.path   # شمارش بر اساس IP و مسیر
```
احتیاط: <span dir="ltr">IP</span> یکسان ممکن است <span dir="ltr">NAT</span> شرکتی باشد.

### ۱۳. OWASP Top 10 (ضریب ۳)
فهرست ده ریسک مهم امنیت وب توسط <span dir="ltr">OWASP</span>. نمونه‌ها (نسخه 2021): **<span dir="ltr">A01 Broken Access Control</span>**، **<span dir="ltr">A02 Cryptographic Failures</span>**، **<span dir="ltr">A03 Injection</span>** (شامل <span dir="ltr">SQLi/XSS</span>)، <span dir="ltr">A04 Insecure Design</span>، <span dir="ltr">A05 Security Misconfiguration</span>، <span dir="ltr">A06 Vulnerable Components</span>، <span dir="ltr">A07 Auth Failures</span>، <span dir="ltr">A08 Integrity Failures</span>، <span dir="ltr">A09 Logging & Monitoring Failures</span>، <span dir="ltr">A10 SSRF</span>. (نسخه جدیدتر ممکن است منتشر شده باشد؛ در مصاحبه بگویید «طبق نسخه‌ای که مطالعه کرده‌ام».)

### ۱۴. GET و POST (ضریب ۲)
* **<span dir="ltr">GET</span>:** پارامترها در **<span dir="ltr">URL</span>** هستند؛ در <span dir="ltr">History</span> مرورگر، <span dir="ltr">Cache</span>، <span dir="ltr">Referer</span> و لاگ‌ها ذخیره می‌شوند؛ طول محدود؛ برای دریافت.
* **<span dir="ltr">POST</span>:** داده در **<span dir="ltr">Body</span>**؛ در <span dir="ltr">URL</span> دیده نمی‌شود؛ برای ارسال/تغییر داده.

پس **<span dir="ltr">GET</span> اطلاعات حساس را نشان می‌دهد** (مثل `?password=...`). اما <span dir="ltr">POST</span> بدون <span dir="ltr">HTTPS</span> هم امن نیست. **SOC:** وجود پسورد یا <span dir="ltr">Token</span> در <span dir="ltr">URL</span> یک یافته (نشت داده) است؛ و حملات <span dir="ltr">POST</span> در <span dir="ltr">Access Log</span> پیش‌فرض دیده نمی‌شوند.

### ۱۵. Authentication و Authorization (ضریب ۲)
* **<span dir="ltr">Authentication</span>:** «تو که هستی؟» (پسورد، <span dir="ltr">MFA</span>، <span dir="ltr">Token</span>) ← شکست = `401`.
* **<span dir="ltr">Authorization</span>:** «چه کاری مجازی؟» (نقش و دسترسی) ← شکست = `403`.

مثال: ورود با حساب کاربر عادی موفق است؛ ورود به پنل <span dir="ltr">Admin</span> ممنوع است. نقص در <span dir="ltr">Authentication</span> ← <span dir="ltr">Broken Authentication</span>؛ نقص در <span dir="ltr">Authorization</span> ← <span dir="ltr">Broken Access Control/IDOR</span>.

### ۱۶. SSL/TLS و Certificate (ضریب ۲)
<span dir="ltr">TLS</span> ارتباط <span dir="ltr">HTTPS</span> را با **محرمانگی، یکپارچگی و احراز هویت سرور** تأمین می‌کند. **<span dir="ltr">Certificate (X.509)</span>** کلید عمومی را به دامنه گره می‌زند و توسط <span dir="ltr">CA</span> امضا می‌شود. در <span dir="ltr">Handshake</span>: کلاینت زنجیره <span dir="ltr">Certificate</span> را اعتبارسنجی می‌کند، کلید نشست (<span dir="ltr">Symmetric</span>) توافق می‌شود (<span dir="ltr">TLS 1.3</span> توصیه می‌شود).  
**SOC:** رمزنگاری دید بازرسی را کم می‌کند (به <span dir="ltr">TLS Inspection</span> نیاز است) و مهاجمان <span dir="ltr">C2</span> را روی <span dir="ltr">HTTPS</span> می‌برند. نشانه‌ها: <span dir="ltr">Certificate</span> منقضی/<span dir="ltr">Self-signed</span>، عدم تطابق دامنه، <span dir="ltr">JA3</span> مشکوک.

---

# بخش ۶: ELK (۲۰ سؤال)

> نام منوها و فیلدها ممکن است بسته به نسخه <span dir="ltr">Kibana</span> و <span dir="ltr">Integration</span>های شما کمی فرق کند؛ در مصاحبه بگویید «بسته به نسخه، مسیر معمولاً این است».

### ۱. KQL برای یک IP مشکوک (ضریب ۵)
```text
source.ip : "203.0.113.50" or destination.ip : "203.0.113.50"
```
قدم‌ها: ۱) <span dir="ltr">Discover</span> و انتخاب <span dir="ltr">Data View</span> مناسب (مثلاً `logs-*`)، ۲) تنظیم **<span dir="ltr">Time Range</span>** حول زمان حادثه، ۳) اجرای <span dir="ltr">Query</span> بالا، ۴) افزودن ستون‌ها (`@timestamp`, `event.dataset`, `event.action`, `user.name`, `host.name`, `destination.port`)، ۵) نگاه به **<span dir="ltr">Top 5 Values</span>** فیلدها در سایدبار برای دیدن الگو.  
<span dir="ltr">Query</span> تکمیلی برای محدود کردن: `source.ip:"203.0.113.50" and event.outcome:"success"`. برای رنج: `source.ip : "10.0.0.0/24"`.  
سپس به سراغ <span dir="ltr">Entity</span>های مرتبط می‌روم (کاربر، هاست، دامنه) و آن‌ها را <span dir="ltr">Pivot</span> می‌کنم. دیدن <span dir="ltr">Event</span> از یک <span dir="ltr">IP</span> «نشانه» است؛ نتیجه‌گیری با زمینه و <span dir="ltr">Threat Intel</span> انجام می‌شود.

### ۲. بررسی جزئیات یک Alert (ضریب ۵)
**مسیر:** `Security ← Alerts` ← کلیک روی <span dir="ltr">Alert</span> (<span dir="ltr">Flyout/Details</span>).  
**اطلاعات کلیدی:** نام <span dir="ltr">Rule</span>، **<span dir="ltr">Severity</span>** و **<span dir="ltr">Risk Score</span>**، دلیل (`Reason`)، زمان، میزبان/کاربر/<span dir="ltr">IP</span>، و <span dir="ltr">MITRE Mapping</span>.  
فیلدها: `kibana.alert.rule.name`، `kibana.alert.severity`، `kibana.alert.risk_score`، `kibana.alert.reason`، `kibana.alert.original_time`.  
**<span dir="ltr">Log</span> محرک:** از تب <span dir="ltr">Table/JSON</span> فیلدهای رویداد اصلی را می‌بینم، یا «<span dir="ltr">Investigate in Timeline</span>»، و برای <span dir="ltr">Endpoint</span> از <span dir="ltr">Process Analyzer</span>. تعریف <span dir="ltr">Rule</span> در **`Rules ← Detection rules`** (<span dir="ltr">Query</span>، <span dir="ltr">Index</span>، <span dir="ltr">Threshold</span>، <span dir="ltr">Schedule</span>). اگر <span dir="ltr">Alert</span> از <span dir="ltr">Kibana Alerting</span> عمومی است، مسیر `Stack Management ← Rules` است.  
بعد: <span dir="ltr">Event</span> اولیه + <span dir="ltr">Event</span>های قبل/بعد در <span dir="ltr">Discover</span>، اضافه‌کردن به <span dir="ltr">Case</span>.

### ۳. AND، OR و NOT در Query (ضریب ۲)
* `and`: هر دو شرط باید برقرار باشد. `or`: حداقل یکی. `not`: شرط را منفی می‌کند.
* در <span dir="ltr">KQL</span>، `and` اولویت بالاتری از `or` دارد؛ برای وضوح از **پرانتز** استفاده می‌کنم.

```text
event.code:4625 and not user.name:"svc_backup" and (source.ip:"10.0.0.5" or source.ip:"10.0.0.6")
```
یعنی ورودهای ناموفق، به‌جز حساب سرویس، از یکی از دو <span dir="ltr">IP</span>.

### ۴. Discover (ضریب ۲)
محیط تعاملی برای **جستجو و مرور مستقیم رویدادها**: انتخاب <span dir="ltr">Data View</span>، <span dir="ltr">Time Range</span>، <span dir="ltr">Query/Filter</span>، سایدبار فیلدها، هیستوگرام و جدول رویدادها (با باز کردن <span dir="ltr">JSON</span> هر <span dir="ltr">Event</span>). کاربرد در <span dir="ltr">SOC</span>: <span dir="ltr">Triage Alert</span>، <span dir="ltr">Hunting</span>، تأیید فرضیه، ساخت <span dir="ltr">Timeline</span> و ذخیره <span dir="ltr">Search</span>.

### ۵. داشبورد داده نشان نمی‌دهد (ضریب ۴)
ترتیب بررسی من، از رایج‌ترین به نادرتر:
۱. **<span dir="ltr">Time Range</span>** (بیشترین علت)  
۲. **<span dir="ltr">Query/Filter</span>های** سراسری داشبورد یا هر <span dir="ltr">Panel</span>  
۳. **<span dir="ltr">Data View</span>** درست و فعال بودن <span dir="ltr">Time Field</span>  
۴. آیا **داده وارد می‌شود؟** در <span dir="ltr">Discover</span> و آخرین `@timestamp`؛ سلامت <span dir="ltr">Agent/Beats/Logstash</span> و <span dir="ltr">Elasticsearch</span> (<span dir="ltr">Index Health</span> و <span dir="ltr">ILM</span>)  
۵. تغییر نام یا <span dir="ltr">Mapping</span> فیلدها یا <span dir="ltr">Panel</span>هایی که به فیلد قدیمی اشاره دارند  
۶. منطقه زمانی یا <span dir="ltr">Timestamp</span> اشتباه (رویدادها در آینده/گذشته)  
۷. **<span dir="ltr">Space/Permission</span>** (دسترسی به <span dir="ltr">Index</span>)

اولویتم اینجا اول چک‌کردن چیزهای ساده و رایج و سپس خط لوله ورود داده است.

### ۶. Alert با Severity بالا و احتمال False Positive (ضریب ۴)
**روش:**
۱. <span dir="ltr">Raw Event</span> را می‌خوانم: دقیقاً چه چیزی <span dir="ltr">Rule</span> را فعال کرد؟  
۲. **<span dir="ltr">Context</span>:** دارایی، کاربر، نقش، <span dir="ltr">Baseline</span> عادی.  
۳. **همبستگی منابع:** <span dir="ltr">AD</span>، <span dir="ltr">VPN</span>، <span dir="ltr">EDR</span>، <span dir="ltr">Proxy</span>، <span dir="ltr">Firewall</span> برای همان <span dir="ltr">IP</span>/کاربر/زمان.  
۴. <span dir="ltr">Threat Intel</span> برای <span dir="ltr">IP</span>/دامنه/هش.  
۵. <span dir="ltr">Change/Maintenance Ticket</span> و تأیید مالک سیستم.  
۶. فعالیت **قبل و بعد** (<span dir="ltr">Follow-up Behavior</span>).  
۷. نتیجه: <span dir="ltr">True Positive / Benign True Positive / False Positive</span> و مستندسازی.  
۸. در صورت <span dir="ltr">False Positive</span> تکراری، درخواست <span dir="ltr">Tuning</span>.

<span dir="ltr">Alert</span> را به صرف «<span dir="ltr">Severity</span> پایین یا قابل‌توجیه» نمی‌بندم بدون شواهد.

### ۷. شرط مفهومی «بیش از ۵ Login ناموفق از یک IP در ۵ دقیقه» (ضریب ۴)
```text
Query:      event.category:authentication and event.outcome:failure     (یا event.code:4625)
Group by:   source.ip
Threshold:  count > 5   (یعنی حداقل ۶)
Window:     5 minutes (اجرا هر ۵ دقیقه با Look-back مناسب)
```
در <span dir="ltr">Elastic Security</span> از **<span dir="ltr">Threshold Rule</span>** استفاده می‌شود. نسخه قوی‌تر با <span dir="ltr">Correlation</span> یا <span dir="ltr">EQL Sequence</span>: چند شکست و سپس یک موفقیت از همان `source.ip` در بازه کوتاه (که سناریوی بخش گزارش‌نویسی است). نکات <span dir="ltr">Tuning</span>: استثنای <span dir="ltr">Scanner</span>ها و <span dir="ltr">NAT</span>، ترکیب با `user.name` برای تفکیک <span dir="ltr">Spray</span>، و تنظیم آستانه بر اساس <span dir="ltr">Baseline</span>.

### ۸. اولین قدم‌ها برای یک Incident جدید در Kibana (ضریب ۴)
۱. **درک محرک:** <span dir="ltr">Alert/Ticket</span>، زمان و <span dir="ltr">Entity</span> (<span dir="ltr">IP</span>، میزبان، کاربر).  
۲. تنظیم **<span dir="ltr">Time Range</span>** حول زمان حادثه (کمی قبل‌تر).  
۳. **<span dir="ltr">Pivot</span>** روی هر <span dir="ltr">Entity</span> در <span dir="ltr">Discover/Timeline</span>.  
۴. تعیین **<span dir="ltr">Scope</span>:** چه چیزی قبل و بعد؟ سیستم‌ها و کاربران دیگر؟  
۵. ساخت **<span dir="ltr">Timeline</span>** رویدادها.  
۶. <span dir="ltr">Enrichment</span> با <span dir="ltr">TI</span>.  
۷. طبقه‌بندی، تعیین <span dir="ltr">Severity</span>، و **<span dir="ltr">Containment</span> یا <span dir="ltr">Escalation</span>** در صورت لزوم.  
۸. **ثبت شواهد** (<span dir="ltr">Saved Search</span>، <span dir="ltr">Export</span>، <span dir="ltr">Screenshot</span>) و مستندسازی در <span dir="ltr">Case</span>.

### ۹. Time Range: Relative و Absolute (ضریب ۳)
از <span dir="ltr">Date Picker</span> بالای صفحه تنظیم می‌شود.
* **<span dir="ltr">Relative</span>:** نسبت به «اکنون» (مثل `Last 15 minutes`)؛ با گذشت زمان **جابه‌جا می‌شود**. برای <span dir="ltr">Monitoring</span> زنده.
* **<span dir="ltr">Absolute</span>:** تاریخ و ساعت **ثابت** (مثل `2026-12-10 21:00` تا `21:30`). برای <span dir="ltr">Investigation</span> و گزارش، چون نتیجه تکرارپذیر است.

یادآوری: <span dir="ltr">Kibana</span> زمان را در <span dir="ltr">Timezone</span> مرورگر نشان می‌دهد درحالی‌که داده‌ها معمولاً <span dir="ltr">UTC</span> ذخیره می‌شوند؛ در <span dir="ltr">Incident</span> باید این را هم‌تراز کنم.

### ۱۰. Data View (Index Pattern) (ضریب ۳)
تعریف می‌کند <span dir="ltr">Kibana</span> کدام <span dir="ltr">Index</span>ها (مثلاً `winlogbeat-*` یا `logs-*`) و کدام **<span dir="ltr">Time Field</span>** را بخواند و فیلدها را چگونه تفسیر کند. بدون آن، <span dir="ltr">Discover/Dashboard</span> داده‌ای نمی‌بیند. ساخت: `Stack Management ← Data Views`. <span dir="ltr">Pattern</span> یا <span dir="ltr">Time Field</span> اشتباه = «No results».

### ۱۱. Free Text و KQL و Wildcard (ضریب ۳)
* **<span dir="ltr">Free Text</span>** (مثل `203.0.113.50`): جستجو در همه فیلدها؛ پرنویز و کندتر.
* **<span dir="ltr">KQL</span> فیلدی** (`source.ip:"203.0.113.50"`): دقیق و سریع.
* **<span dir="ltr">Wildcard</span>:** `user.name:adm*` شامل `admin`، `administrator`، `adm_test`. <span dir="ltr">Wildcard</span> ابتدای مقدار کند است و روی فیلد `keyword` کار می‌کند. حساسیت به حروف بزرگ و کوچک به نوع فیلد (`text`/`keyword`) بستگی دارد.

### ۱۲. محل تنظیمات Detection Rule (ضریب ۳)
`Security ← Rules ← Detection rules` ← باز کردن <span dir="ltr">Rule</span>:
* **<span dir="ltr">Definition</span>:** نوع <span dir="ltr">Rule</span>، <span dir="ltr">Index/Data View</span>، <span dir="ltr">Query</span>، <span dir="ltr">Threshold</span>
* **<span dir="ltr">About</span>:** نام، <span dir="ltr">Severity</span>، <span dir="ltr">Risk Score</span>، <span dir="ltr">MITRE</span>
* **<span dir="ltr">Schedule</span>:** `Runs every` و `Additional look-back`
* **<span dir="ltr">Actions</span>** و تب **<span dir="ltr">Exceptions</span>**

### ۱۳. همبستگی Firewall و Windows با `source.ip` (ضریب ۳)
**اصل:** طبق **<span dir="ltr">ECS</span>**، هر دو منبع <span dir="ltr">IP</span> را در فیلد مشترک `source.ip` ذخیره می‌کنند (در لاگ <span dir="ltr">Windows</span> مثلاً از `IpAddress` در `4625` به `source.ip` نگاشت می‌شود).
```text
source.ip:"203.0.113.50" and (event.dataset:*firewall* or event.code:(4625 or 4624))
```
سپس بر اساس زمان مرتب می‌کنم و روایت می‌سازم: «۱۰:۰۱ <span dir="ltr">Firewall Allow</span> به `3389`، ۱۰:۰۲ تعداد زیادی `4625`، ۱۰:۰۵ یک `4624` <span dir="ltr">Type 10</span>». برای <span dir="ltr">Rule</span>: <span dir="ltr">EQL Sequence</span> با `by source.ip`.  
**چالش‌ها:** <span dir="ltr">NAT</span> (فایروال <span dir="ltr">IP</span> عمومی و <span dir="ltr">Windows</span> <span dir="ltr">IP</span> داخلی)، همگام نبودن ساعت (<span dir="ltr">NTP</span>)، <span dir="ltr">IPv6</span> یا `::ffff:`، و فیلدی که <span dir="ltr">Map</span> نشده است.

### ۱۴. فیلدهای ECS (ضریب ۳)
**هدف <span dir="ltr">ECS</span>:** نام‌گذاری یکسان فیلدها از منابع مختلف، تا یک <span dir="ltr">Query</span> روی همه کار کند.
* `@timestamp`: زمان
* `source.ip` / `destination.ip` / `destination.port`: مبدأ و مقصد
* `user.name`، `host.name`
* `event.action` (چه کاری)، `event.category`، `event.outcome` (`success`/`failure`)، `event.code` (مثل `4625`)
* `process.name`، `process.command_line`، `process.parent.name`
* `file.hash.sha256`، `url.full`، `http.response.status_code`، `user_agent.original`

### ۱۵. Rule با False Positive زیاد (Tuning) (ضریب ۳)
۱. **ریشه‌یابی:** چه رفتار سالمی باعث <span dir="ltr">Alert</span> می‌شود؟  
۲. **<span dir="ltr">Exception</span>** (ترجیحاً): استثنای دقیق و مستند؛ مثلاً یک <span dir="ltr">Process</span> با <span dir="ltr">Path</span> و <span dir="ltr">Signer</span> مشخص، یک سرویس یا <span dir="ltr">Scanner</span> معین، با تاریخ بازبینی.  
۳. تنظیم **<span dir="ltr">Threshold</span>**/<span dir="ltr">Window</span>، یا دقیق‌تر کردن <span dir="ltr">Query</span> (افزودن شرط).  
۴. تنظیم <span dir="ltr">Severity</span> یا ساخت <span dir="ltr">Rule</span> ترکیبی.  
۵. **تست** با داده تاریخی (<span dir="ltr">Rule Preview</span>) و تأیید تغییر.

**هشدار:** <span dir="ltr">Exception</span> خیلی کلی (کل <span dir="ltr">Subnet</span> یا فقط نام <span dir="ltr">Process</span>) یک نقطه‌کور برای مهاجم می‌سازد. <span dir="ltr">Rule</span> را غیرفعال نمی‌کنم مگر آخرین راه.

### ۱۶. Filter (Pill) و Query (ضریب ۲)
* **<span dir="ltr">Query</span> (<span dir="ltr">KQL</span>):** عبارت تایپ‌شده با منطق پیچیده (`OR`، <span dir="ltr">Wildcard</span>، پرانتز).
* **<span dir="ltr">Filter Pill</span>:** شرط ساخت‌یافته (`field is`/`is not`/`exists`)؛ با کلیک روی مقدار (`+/−`)، **قابل غیرفعال، <span dir="ltr">Negate</span> و <span dir="ltr">Pin</span>** است.

هر دو با `AND` ترکیب می‌شوند. برای حذف سریع نویز (مثلاً <span dir="ltr">Negate</span> یک <span dir="ltr">IP</span>) از <span dir="ltr">Filter</span> استفاده می‌کنم، برای منطق پیچیده از <span dir="ltr">Query</span>.

### ۱۷. نمایش ستون‌های مهم در Discover (ضریب ۲)
در سایدبار فیلدها، موس را روی فیلد می‌برم و **<span dir="ltr">Add as column</span>** (آیکون `+`) را می‌زنم: `@timestamp`، `source.ip`، `event.action`، `user.name`... ترتیب با <span dir="ltr">Drag</span> قابل‌تغییر است. ستون‌ها با <span dir="ltr">Saved Search</span> ذخیره می‌شوند.

### ۱۸. Save کردن Search (ضریب ۲)
منوی بالا ← **<span dir="ltr">Save</span>** ← نام (مثل «RDP Failed Logons») ← <span dir="ltr">Save</span>. بعداً با **<span dir="ltr">Open</span>** باز می‌شود، در <span dir="ltr">Dashboard/Visualization</span> استفاده می‌شود و <span dir="ltr">Share Link</span> دارد. <span dir="ltr">Saved Search</span> شامل <span dir="ltr">Query</span>، <span dir="ltr">Filter</span>، ستون‌ها و <span dir="ltr">Sort</span> است؛ <span dir="ltr">Time Range</span> را به‌صورت پیش‌فرض ذخیره نمی‌کند.

### ۱۹. Visualization / Lens (ضریب ۲)
ابزار <span dir="ltr">Drag-and-Drop</span> ساخت نمودار از داده. نمونه <span dir="ltr">SOC</span>: ستون‌نمودار **۱۰ <span dir="ltr">IP</span> برتر با <span dir="ltr">Login</span> ناموفق** (`event.code:4625`، <span dir="ltr">Terms</span> روی `source.ip`)، نمودار خطی تعداد <span dir="ltr">Failed Login</span> در زمان برای دیدن <span dir="ltr">Spike</span>، نقشه <span dir="ltr">Geo</span> ورودهای <span dir="ltr">VPN</span>. در <span dir="ltr">Dashboard</span> برای مانیتورینگ و گزارش مدیریتی استفاده می‌شود.

### ۲۰. Export نتایج (CSV) (ضریب ۲)
در <span dir="ltr">Discover</span>: **`Share ← CSV Reports ← Generate CSV`** (یا <span dir="ltr">Export</span>) و دانلود از `Stack Management ← Reporting`. یک <span dir="ltr">Saved Search</span> ممکن است لازم باشد، و حجم/ردیف‌ها محدودیت دارند. روش دیگر: <span dir="ltr">Panel</span> داشبورد ← <span dir="ltr">Inspect</span> ← <span dir="ltr">Download CSV</span>. نکات: <span dir="ltr">Time Range</span> و ستون‌ها قبل از <span dir="ltr">Export</span> درست باشند؛ فایل شامل داده حساس است و باید با <span dir="ltr">Access Control</span> نگهداری شود. دسترسی به <span dir="ltr">Reporting</span> به <span dir="ltr">Role</span> و <span dir="ltr">Licence</span> بستگی دارد.

---

# بخش ۷: گزارش‌نویسی (۱ سناریو، ضریب ۵)

> **سناریو:** <span dir="ltr">Rule</span> با عنوان «چند <span dir="ltr">Login</span> ناموفق و سپس یک <span dir="ltr">Login</span> موفق از یک <span dir="ltr">IP</span>» فعال شده. گزارش کامل و <span dir="ltr">Ticket</span> بنویسید.  
> **یادآوری:** سؤال می‌گوید بدون <span dir="ltr">AI</span> نوشته شود؛ بنابراین این بخش یک **الگوی مطالعه** است. ساختار را یاد بگیرید و در مصاحبه با کلمات و داده‌های همان سناریو (نه کپی این متن) بنویسید. اعداد و نام‌ها در مثال زیر **فرضی** هستند.

## الف) فرآیند تحلیل (در ذهن)
۱. **<span dir="ltr">Alert</span> را اعتبارسنجی کنم:** <span dir="ltr">Rule</span> دقیقاً چه شرطی دارد؟ (مثلاً $\ge 10$ شکست در ۵ دقیقه، سپس موفقیت)  
۲. **منبع را بشناسم:** <span dir="ltr">IP</span> داخلی یا خارجی؟ <span dir="ltr">Geo/ASN</span>؟ سابقه؟ <span dir="ltr">Reputation</span>؟  
۳. **هدف:** کدام حساب و سیستم؟ حساب <span dir="ltr">Privileged</span> یا عادی؟ سرویس در معرض اینترنت (<span dir="ltr">RDP/VPN/SSH</span>/وب)؟  
۴. **الگو:** <span dir="ltr">Brute Force</span> (یک کاربر)، <span dir="ltr">Spray</span> (چند کاربر) یا اشتباه کاربر؟ <span dir="ltr">SubStatus</span> در <span dir="ltr">Windows</span> چه می‌گوید؟  
۵. **بعد از موفقیت:** <span dir="ltr">LogonType</span>، ساعت، <span dir="ltr">Geo</span>، پروسس‌های اجراشده، اتصال خروجی، تغییر حساب و گروه، دسترسی به فایل‌ها.  
۶. **همبستگی:** <span dir="ltr">VPN</span>، <span dir="ltr">EDR</span>، <span dir="ltr">AD</span>، <span dir="ltr">Proxy</span>، تأیید کاربر و تیم.  
۷. **طبقه‌بندی:** <span dir="ltr">True Positive / False Positive / Benign TP</span>.  
۸. **اقدام و <span dir="ltr">Escalation</span>.**

## ب) نمونه گزارش

**عنوان:** <span dir="ltr">Successful Login</span> پس از <span dir="ltr">Failed Login</span>های متعدد از <span dir="ltr">IP</span> خارجی روی حساب `jdoe` (احتمال <span dir="ltr">Compromise</span>)

| فیلد | مقدار |
| :--- | :--- |
| <span dir="ltr">Ticket ID</span> | `INC-2026-XXXX` |
| زمان تشخیص | `2026-12-10 21:20 (UTC)` |
| <span dir="ltr">Rule</span> | <span dir="ltr">Multiple Failed Logins Followed by Success</span> |
| <span dir="ltr">Severity</span> | **<span dir="ltr">High</span>** (به‌دلیل موفقیت ورود از <span dir="ltr">IP</span> خارجی؛ در صورت تأیید <span dir="ltr">Compromise</span> قابل ارتقا به <span dir="ltr">Critical</span>) |
| وضعیت | <span dir="ltr">Open — Investigating</span> |
| تحلیلگر | (نام شما) |

**۱. چه اتفاقی افتاد؟**  
بین ساعت `21:08` تا `21:14`، تعداد ۲۷ ورود ناموفق (<span dir="ltr">Event 4625</span>) به حساب `jdoe` از <span dir="ltr">IP</span> `203.0.113.50` ثبت شد و در ساعت `21:15` یک ورود موفق (<span dir="ltr">Event 4624</span>، <span dir="ltr">LogonType 10</span>) از همان <span dir="ltr">IP</span> روی سرور `RDP-SRV01` رخ داد.

**۲. کِی؟** شروع `21:08`، ورود موفق `21:15`، زمان <span dir="ltr">Alert</span> `21:20 (UTC)`.

**۳. کجا؟**
* **<span dir="ltr">Source</span>:** `203.0.113.50` (خارج از سازمان؛ <span dir="ltr">Geo/ASN</span>: ...؛ <span dir="ltr">Reputation</span>: ...)
* **<span dir="ltr">Target</span>:** سرور `RDP-SRV01` (`10.10.5.20`)، حساب `jdoe`
* سرویس: <span dir="ltr">RDP</span> روی `3389` (در معرض <span dir="ltr">VPN</span>/اینترنت؟)

**۴. شدت و دلیل:**  
<span dir="ltr">High</span>، چون الگوی <span dir="ltr">Brute Force</span> با ورود موفق همراه است، منبع خارجی و ورود از نوع <span dir="ltr">Remote Interactive</span> است. اگر نشانه‌های فعالیت پس از ورود تأیید شوند، به <span dir="ltr">Critical</span> ارتقا می‌یابد.

**۵. تحلیل:**
* **شواهد:** (۱) ۲۷ شکست با <span dir="ltr">SubStatus</span> `0xC000006A` (پسورد غلط، نام کاربری درست)، (۲) فاصله زمانی کم بین تلاش‌ها که نشان‌دهنده ابزار خودکار است، (۳) موفقیت بلافاصله پس از شکست‌ها، (۴) این <span dir="ltr">IP</span> قبلاً هرگز با این حساب لاگین نکرده است (<span dir="ltr">Baseline</span>)، (۵) ساعت خارج از ساعت کاری کاربر.
* **فرضیه‌ها:** الف) <span dir="ltr">Brute Force</span> موفق ← <span dir="ltr">Compromise</span>. ب) کاربر خودش (پسورد را اشتباه زد، از <span dir="ltr">VPN</span> یا مکان جدید) ← <span dir="ltr">FP/Benign</span>. ج) سرویس/ابزار با پسورد قدیمی.
* **وضعیت شواهد:** تا این لحظه فقط **«<span dir="ltr">Suspicious</span> — احتمال بالای <span dir="ltr">Compromise</span>»** است؛ اثبات قطعی نیست. برای تأیید: فعالیت بعد از لاگین (<span dir="ltr">Sysmon 1/4688</span>)، اتصال‌های خروجی، ساخت حساب/تغییر گروه، و تأیید کاربر.
* **نگاشت <span dir="ltr">MITRE</span>:** `T1110` (<span dir="ltr">Brute Force</span>)، `T1078` (<span dir="ltr">Valid Accounts</span>)، `T1021.001` (<span dir="ltr">RDP</span>).

**۶. اقدامات پیشنهادی (و انجام‌شده):**
1. **فوری:** تماس با `jdoe` و تأیید اینکه آیا ورود کار او بوده است.
2. اگر تأیید نشد: **غیرفعال کردن موقت حساب/ریست پسورد، خاتمه <span dir="ltr">Session</span>های فعال، <span dir="ltr">Isolation</span> سرور** با هماهنگی تیم <span dir="ltr">IR</span>.
3. **مسدودسازی** `203.0.113.50` در فایروال (و حذف تجمعی <span dir="ltr">IP</span>های مرتبط).
4. **<span dir="ltr">Scope</span>:** جستجوی همان <span dir="ltr">IP</span> و حساب در سایر سیستم‌ها (<span dir="ltr">VPN</span>، <span dir="ltr">Web</span>، <span dir="ltr">AD</span>) و بررسی حرکت جانبی (`4648`، <span dir="ltr">Type 3</span>، `7045`).
5. **<span dir="ltr">Hunt</span>:** پروسس‌ها و فایل‌های جدید، <span dir="ltr">Scheduled Task</span> و سرویس تازه و <span dir="ltr">Persistence</span>.
6. **بهبود:** فعال‌سازی <span dir="ltr">MFA</span>، محدود کردن <span dir="ltr">RDP</span> از اینترنت (<span dir="ltr">VPN/NLA</span>)، تنظیم <span dir="ltr">Lockout Policy</span>، <span dir="ltr">Tuning Rule</span>.
7. **<span dir="ltr">Escalate</span>** به <span dir="ltr">Tier 2/IR</span> در صورت وجود هر نشانه پس از لاگین.

**۷. <span dir="ltr">IOC</span>ها:** <span dir="ltr">IP</span> `203.0.113.50`، حساب `jdoe`، سرور `RDP-SRV01`، <span dir="ltr">Event ID</span>های `4625`/`4624`.

**۸. پیوست‌ها:** <span dir="ltr">Screenshot</span> یا <span dir="ltr">Export CSV</span> از <span dir="ltr">Event</span>ها، <span dir="ltr">Saved Search</span> در <span dir="ltr">Kibana</span>، نتایج <span dir="ltr">TI</span>.

## ج) فیلدهای Ticket (خلاصه برای ثبت)
* **<span dir="ltr">Title</span>:** `[High] Successful RDP login after multiple failed attempts – jdoe – 203.0.113.50`
* **<span dir="ltr">Category</span>:** <span dir="ltr">Credential Access / Brute Force</span> | **<span dir="ltr">Status</span>:** <span dir="ltr">In Progress</span> | **<span dir="ltr">Assigned</span>:** (شما) → <span dir="ltr">Escalated: Tier 2</span>
* **<span dir="ltr">Description</span>:** خلاصه ۳ خطی + لینک <span dir="ltr">Alert</span> + <span dir="ltr">Timeline</span> کوتاه
* **<span dir="ltr">Next Action</span>:** تماس با کاربر، بررسی فعالیت پس از ورود، <span dir="ltr">Containment</span> در صورت تأیید
* **<span dir="ltr">SLA/Priority</span>:** مطابق <span dir="ltr">Severity</span>

## د) نکات ارزیابی گزارش
* **<span dir="ltr">Timeline</span>** و زمان‌ها را دقیق بنویسید (با <span dir="ltr">Timezone</span>).
* **فکت** را از **تحلیل و فرض** جدا کنید («مشاهده شد…» در برابر «احتمال دارد…»).
* یک **توصیه عملی و اولویت‌بندی‌شده** بدهید و «چه کسی چه کاری» را روشن کنید.
* زبان کوتاه، فنی و بدون ادعای قطعی که شواهد ندارد.

---

# چک‌لیست نهایی قبل از مصاحبه
* هر <span dir="ltr">Event ID</span> را با «چه می‌گوید + کجا ثبت می‌شود + چه چیزی مشکوک است» به خاطر بسپارید: `4624`/`4625`، `4688`، `4720`، `4740`، `1102`، `4104`، `7045`، `4672`.
* برای هر پاسخ سه جمله آماده داشته باشید: **تعریف، نشانه در لاگ، اقدام <span dir="ltr">SOC</span>**.
* همیشه بین «نشانه مشکوک» و «اثبات حمله» تفاوت بگذارید و بگویید برای تأیید چه چیزی را بررسی می‌کنید.
* دستورهای پرکاربرد را روان بنویسید: `grep`، `awk|sort|uniq -c`، `find`، `ss`، `journalctl`، فیلتر <span dir="ltr">Wireshark</span> و <span dir="ltr">KQL</span>.

</div>
