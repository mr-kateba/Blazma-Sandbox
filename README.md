<div dir="rtl">

<p align="center">
  <img src="assets/nakhla-sandbox-256.png" width="96" alt="شعار Nakhla Sandbox" />
</p>

<h1 align="center">Nakhla Sandbox</h1>
<p align="center">حلّل ملفات Windows المشبوهة داخل بيئة معزولة، واحصل على تقرير مفهوم.</p>

**العربية** · [English](README.en.md)

كانت تسمى Blazma Sandbox سابقاً.

![نظرة عامة على التقرير](docs/screenshots/03-report-overview-ar.png)

## ماذا يفعل

يفحص Nakhla Sandbox الملف دون تشغيله، ثم يشغّله داخل **Windows Sandbox** مؤقتة (أو جهاز
VirtualBox / Hyper-V افتراضي تجهّزه أنت)، ويسجّل ما يفعله، ويشرح النتيجة:

- **ماذا حدث:** خط زمني، وشجرة العمليات، وسلاسل السلوك.
- **لماذا يهم:** شرح واضح ودرجة خطورة يمكن تتبّعها قاعدةً قاعدة.
- **الدليل:** كل نتيجة مرتبطة بالأحداث التي بُنيت عليها.

ويعرض الملفات المضغوطة ويستخرج منها (ZIP وRAR و7z وTAR وGZip)، ويفحص روابط الويب، ويستخدم
قواعد YARA الخاصة بك، ويكشف وسائل البقاء بعد إعادة التشغيل، ويربط النتائج بـ MITRE ATT&CK،
ويقارن بين تحليلين، ويصدّر HTML وPDF وJSON وSTIX 2.1 وMISP ومسودات قواعد Sigma وYARA.
وله سطر أوامر للسكربتات (`nakhla-sandbox`، والاسم القديم `blazma` ما زال يعمل). بالعربية والإنجليزية.

Nakhla Sandbox ليس برنامج مكافحة فيروسات. الدرجة المرتفعة تصف سلوكًا لوحظ، ولا تثبت وحدها أن
الملف خبيث. استخدمه للتحليل الدفاعي والبحث المصرّح به فقط.

## التنزيل

- [آخر إصدار](https://github.com/mr-kateba/Blazma-Sandbox/releases/latest): الملف `NakhlaSandbox-<version>-setup.exe` أو النسخة المحمولة ZIP.
- أو ثبّته وحدّثه من [مشغّل نخلة](https://github.com/mr-kateba/blazma-launcher-releases/releases/latest).

المثبّت لحسابك فقط ولا يحتاج صلاحيات المسؤول. يحلّ محل Blazma Sandbox المثبّت في مكانه،
ويحتفظ بتحليلاتك وإعداداتك ومفاتيح API المحفوظة. قد يظهر تحذير SmartScreen لأن البرنامج غير
موقّع رقميًا: اختر **مزيد من المعلومات** ثم **تشغيل على أي حال**.

**المتطلبات:** Windows 10 (1903 أو أحدث) أو Windows 11. تشغيل الملفات يحتاج Windows Sandbox
(إصدار Pro أو Enterprise أو Education مع تفعيل المحاكاة الافتراضية) أو جهازًا افتراضيًا جاهزًا،
راجع [docs/VIRTUAL-MACHINES.md](docs/VIRTUAL-MACHINES.md). التحليل التجريبي يعمل على أي جهاز.

## صور من البرنامج

| | |
|---|---|
| ![لوحة التحكم](docs/screenshots/01-dashboard-ar.png) | ![الخط الزمني](docs/screenshots/04-report-timeline-ar.png) |
| ![الإعدادات](docs/screenshots/15-settings-appearance-ar.png) | ![التقرير بالإنجليزية](docs/screenshots/03-report-overview-en.png) |

الصور من التحليل التجريبي المدمج (بيانات مصطنعة عليها علامة DEMO).

## البناء من المصدر

يحتاج .NET 10 SDK على Windows.

```powershell
git clone https://github.com/mr-kateba/Blazma-Sandbox
cd Blazma-Sandbox
dotnet build Blazma.Sandbox.slnx
dotnet test  Blazma.Sandbox.slnx
pwsh scripts/publish.ps1   # publish/NakhlaSandbox والمثبّت إن كان Inno Setup 6 مثبّتًا
```

المزيد: [البنية](docs/ARCHITECTURE.md) · [سطر الأوامر](docs/CLI.md) · [YARA](docs/YARA.md) ·
[حزم القواعد](docs/RULE-PACKS.md) · [الأجهزة الافتراضية](docs/VIRTUAL-MACHINES.md) · [نموذج الأمان](SECURITY.md) ·
[المساهمة](CONTRIBUTING.md) · [ملاحظات الإصدارات](docs/releases).

## الخصوصية

كل شيء يبقى على جهازك: لا قياس استخدام ولا رفع ملفات. البحث في VirusTotal وMalwareBazaar
ونموذج الذكاء الاصطناعي المحلي معطّلة حتى تفعّلها، وحتى عندها لا يُرسل إلا SHA-256 للملف (أو
التقرير بعد إخفاء البيانات الشخصية، لخادم ذكاء اصطناعي محلي)، ولا يُرسل الملف أبدًا. مفاتيح API
مشفّرة بـ Windows DPAPI. البيانات في `%LocalAppData%\Nakhla\Sandbox` (أو `%LocalAppData%\Blazma\Sandbox`
للتثبيتات السابقة لتغيير الاسم) وتبقى عند إلغاء التثبيت.

## الترخيص

MIT، راجع [LICENSE](LICENSE). خطوط Readex Pro وIBM Plex Sans Arabic وIBM Plex Mono مرخّصة بموجب
SIL Open Font License ([assets/fonts](assets/fonts)).

</div>
