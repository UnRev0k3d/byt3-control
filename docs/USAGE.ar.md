# استخدام byt3-control

[English](USAGE.md) | العربية

## الفكرة
آلة ويندوز لا ترى إلا شبكة داخلية، وديبيان هي كل ما عليها. أي اتصال من العينة ينتهي هنا:

```mermaid
flowchart LR
  W["العينة<br/>10.10.10.10"] -->|"أي اسم نطاق"| D["dnsmasq"]
  W -->|"HTTP و SMTP و FTP وغيرها"| I["INetSim"]
  W -->|"عنوان IP ثابت"| N["nftables"] --> I
  W -->|"منفذ خاص"| L["مستمع TCP"]
  D & I & L --> S["خادم اللوحة"] --> G["lab-gui"]
  W -. "كل الحزم" .-> T["tcpdump: ملف pcap"]
```

## المتطلبات
- ديبيان 13 بلا سطح مكتب، وذاكرة 2GB. [النسخة المطلوبة](https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/) هي `debian-13.x.x-amd64-netinst.iso`، وخطوات تثبيتها في [دليل byt3-vm](https://github.com/UnRev0k3d/byt3-vm/blob/main/GUIDE.ar.md#1-ديبيان).
- كارت على Internal Network باسم `malnet`. ويُفضل كارت ثانٍ NAT للتثبيت والتحديث، ويُفصل أثناء التحليل.
- اسم الكارت الأول `enp0s3`. إن كان غيره: `sudo LAB_IF=NAME ./debian/install.sh`

## جلسة كاملة
1. تأكد من العزل. الشبكة تُضبط من VirtualBox، واللوحة لا تستطيع رؤيتها. يوفر [byt3-vm](https://github.com/UnRev0k3d/byt3-vm) سكربتات للفحص.
2. ابدأ الجلسة: `sudo lab start sample1`، أو من شاشة "الجلسة" في `lab-gui`. الأمران يتحكمان في الجلسة نفسها.
3. شغّل العينة في ويندوز، وراقب "البث الحي".
4. إن سكتت العينة أو احتاجت منفذاً خاصاً فانظر [ماذا أفعل إذا](#ماذا-أفعل-إذا).
5. انسخ المؤشرات من شاشة "المؤشرات" إلى تقريرك.
6. أوقف الجلسة: `sudo lab stop`. ملف الحزم في `~/captures`.

## شاشات اللوحة

<div dir="rtl">

| الشاشة | ما تفعله فيها |
|---|---|
| الجلسة | البدء والإيقاف، وحالة الخدمات، وعدد الاتصالات المحوّلة، وشارة العزل |
| البث الحي | الأحداث لحظة حدوثها، مع تصفية DNS وHTTP وCONN. اضغط حدثاً لترى تفاصيله |
| قواعد DNS | جعل نطاق غير موجود، أو إعطاؤه عنواناً آخر |
| المستمعات | فتح منفذ TCP وعرض ما يصل إليه Hex وText |
| الالتقاطات | ملفات pcap وتنزيلها |
| المؤشرات | النطاقات والعناوين والروابط، بنسخ defanged وجدول Markdown |

</div>

`F5` للتحديث و`Ctrl+Q` للخروج. تعمل `lab-gui` من شاشة نصية بلا سطح مكتب.

شارة العزل تفحص شبكة ديبيان فقط، وتقول إن الآلة غير معزولة ما دام كارت الإدارة موصولاً. هذا مقصود.

## ماذا أفعل إذا

<div dir="rtl">

| الحالة | الخطوة |
|---|---|
| بحثت العينة عن نطاق ثم توقفت | ربما تتوقف لأن النطاق موجود. اجعله غير موجود من "قواعد DNS" وأعد تشغيلها |
| حاولت الاتصال بمنفذ لا يرد | افتح مستمعاً على المنفذ نفسه وأعد تشغيلها |
| اتصلت بعنوان IP مباشر | لا شيء، التحويل تلقائي. العنوان الأصلي في "البث الحي" وفي الـ pcap |
| طلبت ملفاً بمحتوى معين | أضف `http_static_fakefile` في `/etc/inetsim/inetsim.conf` وضع الملف في `/var/lib/inetsim/http/fakefiles` |
| فشل اتصال HTTPS | العينة ترفض الشهادة المزيفة. النطاق يبقى ظاهراً، والمحتوى لا |
| `enp0s3 does not have 10.10.10.1` | `sudo nmcli con up lab` |
| `WARNING: this machine still has a way out` | كارت الإدارة موصول. افصله من جهازك: `isolation.sh manage-off DEBIAN_VM` |
| اللوحة لا تفتح | `systemctl status byt3-control` ثم `journalctl -u byt3-control` |

</div>

## المكونات

<div dir="rtl">

| المكون | مكانه بعد التثبيت | دوره |
|---|---|---|
| `debian/lab` | `/usr/local/sbin/lab` | يبدأ الجلسة ويوقفها. يعمل دون اللوحة |
| `backend/lab_server.py` | `/opt/byt3-control/`‎ | يقرأ السجلات والحزم ويقدمها JSON |
| `web/`‎ | `/opt/byt3-control/web/`‎ | الواجهة |
| `debian/lab-gui` | `/usr/local/bin/lab-gui` | نافذة تعرض الواجهة بلا متصفح |
| `byt3-control.service` | systemd | يشغّل الخادم على `127.0.0.1:8088` |
| `inetsim.service` | systemd | يضمن إغلاق كل عمليات INetSim عند الإيقاف |
| `dnsmasq-lab.conf` | `/etc/dnsmasq.d/lab.conf` | كل اسم يشير إلى `10.10.10.1` |

</div>

السجلات: `/var/log/dnsmasq-lab.log` و`/var/log/inetsim/service.log`. القواعد التي تضيفها من اللوحة: `/etc/dnsmasq.d/lab-rules.conf`.

## الـ API
محلي فقط. طلبات التعديل تحتاج الترويسة `X-Lab: 1`.

<div dir="rtl">

| الطلب | النتيجة |
|---|---|
| `GET /api/status` | حالة الجلسة والخدمات |
| `GET /api/events?after=N` | الأحداث بعد الرقم N |
| `GET /api/iocs` | المؤشرات |
| `GET /api/captures` | قائمة ملفات pcap |
| `GET` و`PUT /api/dns/rules` | قواعد DNS |
| `GET /api/captures/FILE` | تنزيل ملف pcap |
| `GET` و`POST /api/listeners` | المنافذ المفتوحة، أو فتح منفذ |
| `DELETE /api/listeners/PORT` | إغلاق منفذ |
| `POST /api/session/start` و`/stop` | بدء الجلسة وإيقافها |

</div>

```bash
curl -s http://127.0.0.1:8088/api/iocs
```
